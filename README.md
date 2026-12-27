# ELK SIEM & AI 자동 알림 실습

실시간 위협 탐지 로그와 주기적 취약점 진단 결과를 **ELK 스택(8.17.3)** 한곳에 모아 보고, 위험 이벤트가 뜨면 **Discord 알림과 AI(Gemini) 조치 가이드**까지 자동으로 받도록 구성한 개인 실습 프로젝트입니다.

> **안내:** 실제 보안 솔루션 연동 테스트를 마친 뒤, 사내 정보·제품명·내부 DB 구조를 모두 빼고 Docker와 Python 3만으로 다시 실행해 볼 수 있게 범용으로 정리했습니다.

---

## 1. 전체 구조

```mermaid
flowchart LR
    subgraph Sources["보안 로그 / 점검 결과"]
        RT["실시간 위협 탐지<br/>(웹셸 / 파일 변조)<br/>Syslog UDP 5514"]
        VB["주기적 취약점 점검<br/>(설정 취약점 / CCE)<br/>Python Cron 배치"]
    end

    subgraph ELK["ELK Stack 8.17.3 (Docker Compose)"]
        LS["Logstash (:5514)<br/>NULL 제거 · 로그 파싱<br/>위험도 분류"]
        ES["Elasticsearch (:9200)<br/>realtime-detect-*<br/>vuln-scan-*<br/>공통 필드: host.ip"]
        KB["Kibana (:5601)<br/>서버 IP 기준 교차 확인"]
    end

    subgraph SOAR["자동 알림 · 조치 가이드"]
        AL["Python 스크립트 (1분 Cron)<br/>중복 방지 · 서버별 요약"]
        AI["Google Gemini API<br/>(gemini-3.5-flash-lite)<br/>위험 요약 + 점검 명령어"]
        DC["Discord Webhook<br/>알림 카드 발송"]
    end

    RT -- "UDP/TCP 5514" --> LS --> ES
    VB -- "HTTP POST /_bulk" --> ES
    ES --> KB
    ES --> AL
    AL <--> AI
    AL --> DC
```

---

## 2. 이렇게 구성한 이유

1. **로그 성격에 따라 수집 방식을 나눴습니다**
   - **실시간 탐지 (`realtime-detect-*`):** 웹셸이나 파일 변조처럼 바로 알아야 하는 이벤트는 Syslog(UDP 5514)로 즉시 받아 옵니다.
   - **취약점 점검 (`vuln-scan-*`):** 주기적으로 도는 점검 결과는 Python 스크립트(Cron)로 일정 시간마다 가져옵니다.
2. **IP 필드 이름을 `host.ip`로 통일했습니다**
   - 두 인덱스의 서버 IP 필드 이름을 `host.ip`로, 위험도 필드 이름을 `severity`로 맞췄습니다. 덕분에 Kibana 대시보드에서 특정 서버 IP를 고르면 *탐지된 공격*과 *남아 있는 취약점*을 한 화면에서 같이 볼 수 있습니다.
3. **같은 데이터가 두 번 쌓이거나 알림이 도배되지 않게 막았습니다**
   - 취약점 적재 시 문서 ID를 `{host_ip}_{item_code}_{scan_id}`로 고정해, 스크립트를 여러 번 다시 돌려도 중복으로 쌓이지 않게 했습니다.
   - 알림 스크립트는 이미 보낸 ID를 `sent_ids.json`에 기록해 두고, 취약점 결과는 서버·점검 번호별로 카드 1장으로 묶어 보냅니다.
4. **설치 부담을 줄이고, 비밀값은 따로 뺐습니다**
   - Python 기본 라이브러리만 써서 별도 `pip install` 없이 바로 돌아갑니다.
   - API 키와 Webhook URL은 `.env`(`chmod 600`)에만 두고 `.gitignore`로 GitHub에 올라가지 않게 막았습니다.
5. **AI가 안 돼도 기본 알림은 오게 했습니다**
   - Gemini API 호출이 실패하거나 늦어져도 기본 보안 알림은 빠지지 않고 발송되도록 예외 처리를 넣었습니다.

---

## 3. 폴더 구성

```text
elk-siem-ai-soar-lab/
├── README.md
├── .gitignore
├── .env.example                            # 환경변수 예시 (실제 키 없음)
├── elk/
│   ├── docker-compose.yml                  # ELK 8.17.3 (ES 1GB / LS 512MB)
│   └── logstash/pipeline/logstash.conf     # Syslog 전처리 + 파싱 + 위험도 분류
├── collectors/
│   └── vuln-batch/
│       ├── sync_vuln_to_elk.py             # 취약점 결과 적재 스크립트
│       └── sample_vuln_report.json         # 테스트용 샘플 데이터
├── alerter/
│   └── elk_discord_alerter.py              # ES 조회 + Gemini AI + Discord 알림
└── scripts/
    └── send_sample_syslog.sh               # 실시간 이벤트 테스트 발송 스크립트
```

---

## 4. 실행해 보기

### 준비물
- Linux (Ubuntu / Rocky Linux 등) — 메모리 4GB 이상 권장
- Docker & Docker Compose v2
- Python 3.9+

> 실습 전용 구성이라 `xpack.security.enabled=false`로 두었습니다. 외부에 노출하지 말고 로컬(`127.0.0.1`) 환경에서만 테스트하는 것을 권장합니다.

### 1) ELK 실행
```bash
# Elasticsearch 실행에 필요한 커널 설정
sudo sysctl -w vm.max_map_count=262144

# 컨테이너 실행
cd elk && docker compose up -d

# 정상 동작 확인 ("green" 또는 "yellow")
curl -s http://localhost:9200/_cluster/health?pretty
```

### 2) 실시간 탐지 로그 테스트 (`realtime-detect-*`)
```bash
chmod +x scripts/send_sample_syslog.sh
./scripts/send_sample_syslog.sh 127.0.0.1 5514

# 파싱 결과 확인 (host.ip, event_type, severity, file_path)
sleep 3
curl -s "http://localhost:9200/realtime-detect-*/_search?pretty&size=2&sort=@timestamp:desc"
```

### 3) 취약점 점검 결과 테스트 (`vuln-scan-*`)
```bash
python3 collectors/vuln-batch/sync_vuln_to_elk.py

# 적재 건수 확인 (다시 실행해도 개수가 늘어나지 않아야 정상)
curl -s "http://localhost:9200/vuln-scan-*/_count?pretty"
```

### 4) Kibana 대시보드 만들기
1. 브라우저에서 `http://localhost:5601` 접속
2. **Stack Management → Data Views**에서 두 개 생성
   - `Realtime-Detect`: 인덱스 `realtime-detect-*`, 시간 필드 `@timestamp`
   - `Vuln-Scan`: 인덱스 `vuln-scan-*`, 시간 필드 `@timestamp`
3. **Dashboard → Create dashboard**에서 두 데이터를 올리고, 상단 **Controls → Add control**로 `host.ip`를 추가하면 `10.0.0.11` 기준으로 탐지 로그와 취약점을 같이 볼 수 있습니다.

### 5) Discord + Gemini 자동 알림 실행
```bash
# .env 파일 생성 후 실제 Webhook URL, Gemini API Key 입력
cp .env.example .env
chmod 600 .env

# 수동 테스트 (최근 60분 조회)
python3 alerter/elk_discord_alerter.py --lookback-minutes 60

# 1분마다 실행되도록 Cron 등록
(crontab -l 2>/dev/null; echo "* * * * * /usr/bin/python3 $(pwd)/alerter/elk_discord_alerter.py --lookback-minutes 15 >> /var/log/elk-discord-alerter.log 2>&1") | crontab -
```

---

## 5. 만들면서 해결한 문제들

| 문제 | 원인 | 해결 |
| :--- | :--- | :--- |
| Logstash 파싱 실패 | Syslog 끝에 `\u0000`(NULL) 문자가 붙어 있었음 | Grok 전에 Ruby 필터로 `delete("\u0000").strip` 처리 |
| Rocky Linux 마운트 권한 오류 | SELinux가 컨테이너의 파일 읽기를 막음 | `docker-compose.yml` 볼륨 옵션에 `:ro,Z` 추가 |
| Discord 403 오류 | Python 기본 User-Agent를 Cloudflare가 차단 | 요청 헤더에 `User-Agent`를 직접 지정 |
| Gemini API 404 오류 | 기존 모델(`gemini-2.5-flash-lite`) 사용 불가 | `gemini-3.5-flash-lite`로 변경하고, 실패해도 기본 알림이 가도록 예외 처리 |

---

## 6. 앞으로 해 볼 것
- [ ] **AWS CloudTrail 연동:** CloudTrail 로그를 S3 → Logstash(`aws-cloudtrail-*`)로 받아 온프레미스 + 클라우드 통합 확인
- [ ] **CVE 정보 추가:** 취약점 데이터에 CVE 심각도(CVSS) 같이 표시
