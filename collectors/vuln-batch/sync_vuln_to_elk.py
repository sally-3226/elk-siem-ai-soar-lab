#!/usr/bin/env python3
"""
Batch Vulnerability Collector -> Elasticsearch (vuln-scan-YYYY.MM.DD)
- Uses only Python 3 standard libraries (zero external dependencies).
- Guarantees idempotency via deterministic _id: {host_ip}_{item_code}_{scan_id}.
- Normalizes asset IP into common join key [host][ip] for cross-analysis with realtime alerts.
"""
import argparse
import datetime
import json
import os
import sys
import urllib.request


def load_env(path):
    env = {}
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def load_vuln_records(input_path):
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("Input JSON must be a list of vulnerability records.")
    return data


def bulk_push_to_es(es_host, rows):
    if not rows:
        print("[INFO] No vulnerability records to sync.")
        return

    today = datetime.datetime.now().strftime("%Y.%m.%d")
    index_name = f"vuln-scan-{today}"
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    bulk_lines = []
    fail_count = 0

    for r in rows:
        decision = str(r.get("decision", "UNKNOWN")).upper()
        if decision == "FAIL":
            fail_count += 1
            severity = "HIGH"
            vuln_status = "VULNERABLE"
        elif decision == "PASS":
            severity = "LOW"
            vuln_status = "SAFE"
        else:
            severity = "INFO"
            vuln_status = "MANUAL_OR_NA"

        host_ip = r.get("host_ip", "0.0.0.0")
        item_code = r.get("item_code", "UNKNOWN")
        scan_id = r.get("scan_id", 0)

        # Deterministic _id prevents duplicate documents on repeated Cron runs
        doc_id = f"{host_ip}_{item_code}_{scan_id}"

        doc = {
            "@timestamp": r.get("audit_date") or now_iso,
            "synced_at": now_iso,
            "source_type": "vuln_scanner",
            "log_category": "batch_vulnerability",
            "host": {
                "ip": host_ip,
                "name": r.get("hostname", ""),
                "os": {"name": r.get("os", "")},
            },
            "scan_id": scan_id,
            "item_code": item_code,
            "title": r.get("title", ""),
            "decision": decision,
            "vuln_status": vuln_status,
            "severity": severity,
        }
        bulk_lines.append(json.dumps({"index": {"_index": index_name, "_id": doc_id}}))
        bulk_lines.append(json.dumps(doc, ensure_ascii=False))

    payload = ("\n".join(bulk_lines) + "\n").encode("utf-8")
    req = urllib.request.Request(
        f"{es_host.rstrip('/')}/_bulk",
        data=payload,
        headers={"Content-Type": "application/x-ndjson"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        if body.get("errors"):
            print("[WARN] Some documents failed during bulk indexing.", file=sys.stderr)
        print(f"[OK] Synced to {index_name}: total={len(rows)}, fail={fail_count}")


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    default_input = os.path.join(script_dir, "sample_vuln_report.json")
    default_env = os.path.abspath(os.path.join(script_dir, "..", "..", ".env"))

    parser = argparse.ArgumentParser(description="Sync batch vulnerability scan results to Elasticsearch")
    parser.add_argument("--input", default=default_input, help="Path to vulnerability report JSON")
    parser.add_argument("--env", default=default_env, help="Path to .env file")
    args = parser.parse_args()

    env = load_env(args.env)
    es_host = os.environ.get("ES_HOST") or env.get("ES_HOST", "http://127.0.0.1:9200")

    rows = load_vuln_records(args.input)
    bulk_push_to_es(es_host, rows)


if __name__ == "__main__":
    main()
