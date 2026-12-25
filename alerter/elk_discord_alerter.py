#!/usr/bin/env python3
"""
ELK SIEM -> Gemini AI Remediation -> Discord Webhook Alerter
- Queries realtime-detect-* (CRITICAL/HIGH) and vuln-scan-* (FAIL).
- Deduplicates alerts via local state file (sent_ids.json).
- Groups batch vulnerabilities per host & scan_id to prevent alert fatigue.
- Calls Gemini API for concise threat summary + Linux remediation commands,
  with graceful fallback so security alerts are never dropped if AI fails.
"""
import argparse
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

MAX_STATE_IDS = 5000


def load_env(path):
    env = {}
    if not os.path.exists(path):
        print(f"[ERROR] .env file not found: {path}", file=sys.stderr)
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def load_sent_ids(state_file):
    if not os.path.exists(state_file):
        return []
    try:
        with open(state_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def save_sent_ids(state_file, ids):
    with open(state_file, "w", encoding="utf-8") as f:
        json.dump(ids[-MAX_STATE_IDS:], f)


def es_search(es_host, index_pattern, query_body):
    url = f"{es_host.rstrip('/')}/{index_pattern}/_search"
    data = json.dumps(query_body).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"hits": {"hits": []}}
        raise


def generate_ai_guide(api_key, model, prompt):
    if not api_key or api_key.startswith("YOUR_"):
        return None
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 450},
    }
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            res = json.loads(resp.read().decode("utf-8"))
            text = res["candidates"][0]["content"]["parts"][0]["text"].strip()
            return text[:950] + ("..." if len(text) > 950 else "")
    except Exception as e:
        print(f"[WARN] Gemini API failed (fallback to basic alert): {e}", file=sys.stderr)
        return "AI guide temporarily unavailable — inspect raw event in Kibana."


def send_discord(webhook_url, embeds):
    payload = {
        "username": "ELK SIEM AI Alerter",
        "embeds": embeds[:10],
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (ELK-SIEM-AI-Alerter/1.0)",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status


def check_realtime_detections(es_host, kibana_url, since_iso, sent_set, api_key, model):
    query = {
        "size": 20,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": since_iso}}},
                    {"terms": {"severity.keyword": ["CRITICAL", "HIGH"]}},
                ]
            }
        },
    }
    res = es_search(es_host, "realtime-detect-*", query)
    embeds, new_ids = [], []

    for hit in res.get("hits", {}).get("hits", []):
        doc_id = f"realtime:{hit['_id']}"
        if doc_id in sent_set:
            continue
        src = hit.get("_source", {})
        sev = src.get("severity", "HIGH")
        host_ip = src.get("host", {}).get("ip", "unknown")
        event_type = src.get("event_type", "unknown")
        file_path = src.get("file_path", "-")
        detect_time = src.get("detect_time", src.get("@timestamp", ""))

        prompt = (
            "You are a senior SOC analyst. Write a concise Korean response (under 450 chars) "
            "for the following security alert:\n"
            "1) Threat summary (1-2 lines)\n"
            "2) 2-3 immediate Linux investigation/remediation commands in a ```bash block\n\n"
            f"- Host IP: {host_ip}\n- Severity: {sev}\n- Event Type: {event_type}\n"
            f"- File Path: {file_path}\n- Time: {detect_time}"
        )
        ai_guide = generate_ai_guide(api_key, model, prompt)

        fields = [
            {"name": "Target Host (host.ip)", "value": f"`{host_ip}`", "inline": True},
            {"name": "Severity", "value": f"**{sev}**", "inline": True},
            {"name": "Event Type", "value": f"`{event_type}`", "inline": True},
            {"name": "Target File", "value": f"`{file_path}`", "inline": False},
            {"name": "Detected At", "value": str(detect_time), "inline": True},
            {"name": "Kibana", "value": f"[Open Dashboard]({kibana_url}/app/dashboards)", "inline": True},
        ]
        if ai_guide:
            fields.append({"name": "AI Threat Summary & Remediation", "value": ai_guide, "inline": False})

        embeds.append({
            "title": f"[{sev}] Realtime Threat Detected ({event_type})",
            "color": 0xE74C3C if sev == "CRITICAL" else 0xE67E22,
            "fields": fields,
            "footer": {"text": f"ELK SIEM AI Alerter | Model: {model}"},
        })
        new_ids.append(doc_id)

    return embeds, new_ids


def check_vuln_scans(es_host, kibana_url, since_iso, sent_set, api_key, model):
    query = {
        "size": 500,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"synced_at": {"gte": since_iso}}},
                    {"term": {"decision.keyword": "FAIL"}},
                ]
            }
        },
    }
    res = es_search(es_host, "vuln-scan-*", query)
    grouped = {}

    for hit in res.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        host_ip = src.get("host", {}).get("ip", "unknown")
        scan_id = src.get("scan_id", 0)
        gkey = f"vuln:{host_ip}:{scan_id}"
        if gkey in sent_set:
            continue
        grouped.setdefault(gkey, {
            "host_ip": host_ip,
            "hostname": src.get("host", {}).get("name", ""),
            "scan_id": scan_id,
            "audit_date": src.get("@timestamp", ""),
            "items": [],
        })
        grouped[gkey]["items"].append(src.get("item_code", "UNKNOWN"))

    embeds, new_ids = [], []
    for gkey, info in grouped.items():
        items = sorted(set(info["items"]))
        preview = ", ".join(items[:10]) + (f" (+{len(items) - 10} more)" if len(items) > 10 else "")

        prompt = (
            "You are a Linux hardening expert. Write a concise Korean response (under 450 chars) "
            "for the following vulnerability scan summary:\n"
            "1) Remediation priority summary (1-2 lines)\n"
            "2) 2-3 Linux verification commands in a ```bash block\n\n"
            f"- Host: {info['host_ip']} ({info['hostname']})\n"
            f"- Failed Count: {len(items)}\n- Items: {preview}"
        )
        ai_guide = generate_ai_guide(api_key, model, prompt)

        fields = [
            {"name": "Target Host (host.ip)", "value": f"`{info['host_ip']}` ({info['hostname']})", "inline": True},
            {"name": "Scan ID", "value": f"`#{info['scan_id']}`", "inline": True},
            {"name": "Failed Items", "value": f"**{len(items)}**", "inline": True},
            {"name": "Vulnerable Codes", "value": f"`{preview}`", "inline": False},
            {"name": "Scan Time", "value": str(info["audit_date"]), "inline": True},
            {"name": "Kibana", "value": f"[Open Dashboard]({kibana_url}/app/dashboards)", "inline": True},
        ]
        if ai_guide:
            fields.append({"name": "AI Vulnerability Remediation Guide", "value": ai_guide, "inline": False})

        embeds.append({
            "title": f"[Batch Scan] Unresolved Vulnerabilities Found ({len(items)})",
            "color": 0xF1C40F,
            "fields": fields,
            "footer": {"text": f"ELK SIEM AI Alerter | Model: {model}"},
        })
        new_ids.append(gkey)

    return embeds, new_ids


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    default_env = os.path.abspath(os.path.join(script_dir, "..", ".env"))
    default_state = os.path.join(script_dir, "sent_ids.json")

    parser = argparse.ArgumentParser(description="ELK SIEM -> AI Remediation -> Discord Alerter")
    parser.add_argument("--lookback-minutes", type=int, default=15, help="Query window in minutes (default: 15)")
    parser.add_argument("--env", default=default_env, help="Path to .env file")
    parser.add_argument("--state", default=default_state, help="Path to deduplication state file")
    args = parser.parse_args()

    env = load_env(args.env)
    webhook_url = env.get("DISCORD_WEBHOOK_URL", "")
    es_host = env.get("ES_HOST", "http://127.0.0.1:9200")
    kibana_url = env.get("KIBANA_URL", "http://localhost:5601")
    gemini_key = env.get("GEMINI_API_KEY", "")
    gemini_model = env.get("GEMINI_MODEL", "gemini-3.5-flash-lite")

    if not webhook_url or "YOUR_WEBHOOK" in webhook_url:
        print("[ERROR] Set a valid DISCORD_WEBHOOK_URL in .env", file=sys.stderr)
        sys.exit(1)

    since_iso = (
        datetime.datetime.now(datetime.timezone.utc)
        - datetime.timedelta(minutes=args.lookback_minutes)
    ).isoformat()

    sent_ids = load_sent_ids(args.state)
    sent_set = set(sent_ids)

    r_embeds, r_ids = check_realtime_detections(es_host, kibana_url, since_iso, sent_set, gemini_key, gemini_model)
    v_embeds, v_ids = check_vuln_scans(es_host, kibana_url, since_iso, sent_set, gemini_key, gemini_model)

    all_embeds = r_embeds + v_embeds
    if not all_embeds:
        print(f"[INFO] No new alerts in the last {args.lookback_minutes} minutes.")
        return

    for i in range(0, len(all_embeds), 10):
        status = send_discord(webhook_url, all_embeds[i:i + 10])
        print(f"[OK] Sent Discord alert batch (HTTP {status}, count={len(all_embeds[i:i + 10])})")

    sent_ids.extend(r_ids + v_ids)
    save_sent_ids(args.state, sent_ids)


if __name__ == "__main__":
    main()
