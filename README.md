# ELK SIEM & AI SOAR Automation Lab

온프레미스 환경의 **실시간 위협 탐지 데이터(Push)**와 **주기적 취약점 진단 데이터(Batch)**를 **ELK 스택 8.x**로 통합하고, 공통 키(`host.ip`) 기반 교차 관제부터 **Discord 자동 알림 + Google Gemini LLM 조치 가이드 생성**까지 연결한 SIEM/SOAR 레퍼런스 아키텍처입니다.

> **Note:** 실제 보안 솔루션 연동 검증을 마친 아키텍처에서 사내 자산 정보·제품명·내부 DB 스키마를 모두 제거하고, 누구나 Docker와 Python 3만으로 5분 안에 재현할 수 있도록 범용화한 포트폴리오 프로젝트입니다.

---

## 1. 아키텍처 개요

```mermaid
flowchart LR
    subgraph Sources["이종 보안 데이터 소스"]
        RT["실시간 위협 탐지 솔루션<br/>(WebShell / File Integrity)<br/>Push: Syslog UDP 5514"]
        VB["주기적 취약점 진단 솔루션<br/>(CCE / Config Audit)<br/>Batch: Python Cron"]
    end

    subgraph ELK["ELK Stack 8.17.3 (Docker Compose)"]
        LS["Logstash (:5514)<br/>NULL 제거 · Grok 파싱<br/>severity 자동 분류"]
        ES["Elasticsearch (:9200)<br/>realtime-detect-*<br/>vuln-scan-*<br/>공통 키: host.ip"]
        KB["Kibana (:5601)<br/>host.ip 교차 관제 대시보드"]
    end

    subgraph SOAR["AI 자동 대응 파이프라인"]
        AL["Python Alerter (1분 Cron)<br/>중복 방지 · 서버별 묶음 요약"]
        AI["Google Gemini API<br/>(gemini-3.5-flash-lite)<br/>위협 요약 + Linux 조치 명령어"]
        DC["Discord Webhook<br/>실시간 알림 카드"]
    end

    RT -- "UDP/TCP 5514" --> LS --> ES
    VB -- "HTTP POST /_bulk" --> ES
    ES --> KB
    ES --> AL
    AL <--> AI
    AL --> DC
```

---

## 2. 핵심 설계 포인트

1. **이종 데이터 이중 수집 전략 (Push vs Batch)**
   - **실시간 위협 탐지 (`realtime-detect-*`):** 즉각 대응이 필요한 웹셸/파일변조 이벤트는 Syslog(UDP 5514) Push 방식으로 무지연 수집.
   - **취약점 진단 (`vuln-scan-*`):** 상태(State) 기반 점검 결과는 Python 배치 스크립트(Cron)로 주기 동기화.
2. **스키마 정규화 (`host.ip` 공통 키)**
   - 서로 다른 두 인덱스의 자산 IP 필드를 `host.ip`로 통일하고 위험도 체계를 `severity`로 정규화하여, Kibana 대시보드에서 *"공격이 탐지된 서버의 미조치 취약점"*을 단일 클릭으로 교차 분석.
3. **멱등성(Idempotency) & 알림 피로도 방지**
   - 배치 적재 시 문서 `_id`를 `{host_ip}_{item_code}_{scan_id}`로 고정해 Cron 반복 실행 시 중복 적재 원천 차단.
   - 알림 봇은 `sent_ids.json`으로 발송 이력을 관리하고, 배치 취약점은 서버별 1개의 요약 카드로 묶어 알림 폭탄 방지.
4. **외부 의존성 제로 & 시크릿 격리**
   - 모든 Python 스크립트는 표준 라이브러리(`urllib`, `json` 등)만 사용해 별도 `pip install` 없이 즉시 실행 가능.
   - API Key·Webhook URL은 `.env`(`chmod 600`)로 격리하고 `.gitignore`로 커밋 차단.
5. **AI 장애 대비 Fallback 설계**
   - Gemini API 호출이 실패하거나 지연되어도 기본 보안 알림은 누락 없이 정상 발송되도록 graceful fallback 적용.

---

## 3. 디렉터리 구조

```text
elk-siem-ai-soar-lab/
├── README.md
├── .gitignore
├── .env.example                            # 환경변수 템플릿 (실제 키 미포함)
├── elk/
│   ├── docker-compose.yml                  # 경량 ELK 8.17.3 (ES 1GB / LS 512MB)
│   └── logstash/pipeline/logstash.conf     # Syslog NULL 제거 + Grok + severity 분류
├── collectors/
│   └── vuln-batch/
│       ├── sync_vuln_to_elk.py             # 배치 취약점 적재 스크립트 (멱등 _id)
│       └── sample_vuln_report.json         # 재현용 샘플 취약점 데이터
├── alerter/
│   └── elk_discord_alerter.py              # ES 주기 조회 + Gemini AI + Discord 알림
└── scripts/
    └── send_sample_syslog.sh               # 실시간 웹셸/파일변조 테스트 발송 스크립트
```

---

## 4. 5분 재현 가이드 (Quick Start)

### 사전 요구사항
- Linux (Ubuntu / Rocky Linux 등) — 가용 메모리 4GB 이상 권장
- Docker & Docker Compose v2
- Python 3.9+

### Step 1. 커널 파라미터 설정 및 ELK 스택 기동
```bash
# Elasticsearch 필수 커널 파라미터 설정
sudo sysctl -w vm.max_map_count=262144

# ELK 스택 기동 (이미지 다운로드 포함 약 2분 소요)
cd elk && docker compose up -d

# 클러스터 정상 확인 ("status": "green" 또는 "yellow")
curl -s http://localhost:9200/_cluster/health?pretty
```

### Step 2. 실시간 위협 탐지 시뮬레이션 (`realtime-detect-*`)
```bash
chmod +x scripts/send_sample_syslog.sh
./scripts/send_sample_syslog.sh 127.0.0.1 5514

# 파싱 결과 확인 (host.ip, event_type, severity, file_path 분리 확인)
sleep 3
curl -s "http://localhost:9200/realtime-detect-*/_search?pretty&size=2&sort=@timestamp:desc"
```

### Step 3. 비실시간 취약점 배치 적재 (`vuln-scan-*`)
```bash
python3 collectors/vuln-batch/sync_vuln_to_elk.py

# 적재 건수 확인 (동일 명령 재실행 시에도 문서 수가 늘어나지 않아야 정상 = 멱등성)
curl -s "http://localhost:9200/vuln-scan-*/_count?pretty"
```

### Step 4. Kibana 통합 대시보드 구성
1. 브라우저에서 `http://localhost:5601` 접속
2. **Stack Management → Data Views**에서 두 개 생성:
   - `Realtime-Detect`: 인덱스 패턴 `realtime-detect-*`, 타임스탬프 `@timestamp`
   - `Vuln-Scan`: 인덱스 패턴 `vuln-scan-*`, 타임스탬프 `@timestamp`
3. **Dashboard → Create dashboard**에서 두 Data View의 테이블/차트를 배치하고, 상단 **Controls → Add control**로 공통 키 `host.ip`를 추가하면 `10.0.0.11` 선택 시 실시간 웹셸 탐지와 미조치 취약점을 한 화면에서 교차 확인할 수 있습니다.

### Step 5. Discord + Gemini AI 자동 알림 실행
```bash
# 1. 환경변수 파일 생성 (실제 Webhook URL 및 Gemini API Key 입력)
cp .env.example .env
chmod 600 .env
# .env 파일을 열어 DISCORD_WEBHOOK_URL, GEMINI_API_KEY 설정

# 2. 알림 스크립트 수동 테스트 (최근 60분 조회)
python3 alerter/elk_discord_alerter.py --lookback-minutes 60

# 3. 1분 주기 Cron 등록 (운영 자동화)
(crontab -l 2>/dev/null; echo "* * * * * /usr/bin/python3 $(pwd)/alerter/elk_discord_alerter.py --lookback-minutes 15 >> /var/log/elk-discord-alerter.log 2>&1") | crontab -
```

---

## 5. 주요 트러블슈팅 사례

| 문제 상황 | 원인 | 해결 방법 |
| :--- | :--- | :--- |
| Logstash Grok 파싱 실패 | Syslog 원문 끝에 `\u0000`(NULL 바이트) 포함 | Grok 전에 Ruby 필터로 `delete("\u0000").strip` 전처리 적용 |
| Rocky Linux 마운트 권한 오류 | SELinux enforcing 정책으로 컨테이너 읽기 차단 | `docker-compose.yml` 볼륨 마운트에 `:ro,Z` 옵션 추가 |
| Python `urllib` Discord 403 오류 | 기본 `Python-urllib` User-Agent를 Cloudflare가 차단 | 요청 헤더에 명시적 `User-Agent` 지정 |
| LLM 모델 404 오류 발생 | 구 모델(`gemini-2.5-flash-lite`) 신규 사용자 종료 | 최신 초저가 모델(`gemini-3.5-flash-lite`)로 전환 + Fallback 안전장치 검증 |

---

## 6. 향후 확장 로드맵
- [ ] **AWS CloudTrail 하이브리드 연동:** AWS CloudTrail → S3 → Logstash(`aws-cloudtrail-*`) 연동으로 온프레미스 + 클라우드 통합 관제 확장
- [ ] **CVE 취약점 피드 연계:** 배치 수집기에 CVE 심각도(CVSS) 데이터 통합
