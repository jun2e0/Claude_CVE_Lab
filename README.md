<div align="center">

# 🛡️ Claude CVE Lab

**Claude Code 기반 WordPress 생태계 취약점 연구 자동화 프레임워크**

AI 수동 코드리뷰를 1차 판정 주체로 삼고, 다중 정적·동적 엔진을 백스톱으로 교차검증하여
공개 소프트웨어의 신규 취약점을 발굴·실증·보고(책임있는 공개)하는 연구 워크스페이스.

<br>

![Claude Code](https://img.shields.io/badge/engine-Claude%20Code-6B4FBB)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/lab-Docker%20Compose-2496ED?logo=docker&logoColor=white)
![Target](https://img.shields.io/badge/target-WordPress%20plugins%2Fthemes-21759B?logo=wordpress&logoColor=white)
![Disclosure](https://img.shields.io/badge/policy-Responsible%20Disclosure-2ea44f)
![Scope](https://img.shields.io/badge/scope-local%20Docker%20only-critical)

</div>

---

> [!IMPORTANT]
> **연구 범위** — 테스트 대상은 **본인 소유의 로컬 Docker 환경**에 설치한 공개 배포본(공식 릴리스)뿐이다.
> 타인이 운영 중인 서비스·스테이징·제3자 인프라는 **어떤 경우에도 대상이 아니다.**
> 실제 악용 가능한 결함은 **책임있는 공개(Responsible Disclosure)** 절차(벤더 통지 → 패치 또는 ~90일 유예 후 공개)를 우선한다.

## 📖 개요

`Claude CVE Lab` 은 WordPress 플러그인·테마를 대상으로 한 **반복 가능한 취약점 연구 파이프라인**이다.
핵심 설계 원칙은 하나다 — **"스크립트는 판정자가 아니라 정찰 지도이자 백스톱이고, 정탐 판정의 주체는 Claude 의 수동 코드리뷰(engine 1)다."**

자동 스캐너 단독으로는 함수 경계를 넘는 흐름, "있어야 할 검사가 없는" 접근제어·비즈니스 로직 결함을 놓친다.
그래서 이 프레임워크는 자동 엔진으로 **공격표면 지도**를 싸게 만들어 "어디를 볼지" 좁히고, Claude 가 그 지도를 입력으로
구조적 정독을 수행하며, 로컬 Docker PoC 로 실증한 뒤, 모든 결과(성공·실패)를 지식 베이스(RAG)에 누적해 다음 라운드에서 재사용한다.

- 대상 취득은 `wordpress.org` 공식 배포본에서 **항상 최신 stable** 을 순차적으로 받아온다.
- 진단은 **설치수 밴드**(예: `1000~10000`)로 범위를 정해 라운드 단위로 돈다.
- 제출처(Patchstack / WPScan / Wordfence)별 스코프를 코드(`venue.py`)로 게이팅해 자격을 자동 판정한다.

## ✨ 핵심 특징

- **🧠 Human-in-the-loop 판정** — engine 1(Claude 수동 정독)이 verdict 주체. 자동 결과가 조용하다고 안전하다는 뜻이 아니다.
- **🔬 다중 엔진 교차검증** — 정규식 taint · 함수간 dataflow · Semgrep(AST) · 접근제어 감사 · VDP 8축 · 진입점 스윕을 백스톱으로 동시 적용.
- **🎯 4가지 진단 모드** — 기본 / VDP(정밀) / mVDP(Patchstack managed-VDP 스코프) / Wordfence(버그바운티 스코프).
- **🐳 격리된 Docker 랩** — WordPress + phpMyAdmin + Mailhog + 내부망 SSRF 데모 서비스. 스냅샷·복원으로 언제든 초기화.
- **📚 누적 지식 베이스(RAG)** — 레코드-단위 JSON 으로 findings/failed/sinks/sources 를 쌓아 중복 payload 반복을 방지하고 협업 시 git 충돌을 최소화.
- **⚖️ 제출처 스코프 자동 게이팅** — `venue.py` 가 설치수·벤더·취약점 클래스·권한을 조회해 `IN/OUT/CONDITIONAL` 을 판정.
- **🔗 체이닝 게이트** — 확정 직후 프리미티브를 read 지점까지 추적하도록 강제(미이행 시 라운드 마감 실패).
- **🤝 협업 동기화** — private GitHub 저장소로 툴킷·KB·리포트를 공유, 대상 소스는 공유하지 않고 재취득.

## 🧩 동작 원리 — 파이프라인

```
pick_targets.py            설치수 밴드로 대상 선정 (밴드는 사용자 결정 — 기본값 없음)
      │
      ▼
bulk_scan.py  =  engine 0 + 1b + 2 + 4 + 7 + 8  (정찰 + 백스톱 일괄)
      │
      ├── engine 0   정찰: 엔트리포인트·source·sink 공격표면 지도 (판정 안 함)
      ├── engine 1b  함수간/다단계/2차(stored→read) taint
      ├── engine 2   Semgrep AST/taint 교차판정
      ├── engine 4   접근제어 감사 (미인증 진입점 × 민감 sink × 누락 가드)
      ├── engine 7   VDP 8축 (sqli·xss·upload·poi·rce·ssrf·authbypass·nonce)
      └── engine 8   진입점 스윕 (가드에 못 닿는 AJAX/REST/admin-post)
      │
      ▼
★ engine 1  =  Claude 수동 정독 (verdict 주체)   ← triage.py 가 표면점수로 T1/T2 배분
      │
      ▼
engine 3   동적 확정 — 로컬 Docker PoC 로 실증
      │
      ├── engine 5   n-day: 최신 vs 직전 버전 diff → 조용한 보안패치 추적
      ├── engine 6   CVE 실사: 정말 신규인지 NVD 대조 (종료 게이트)
      └── §I 체이닝   프리미티브를 read 지점까지 추적 (임팩트 확정)
      │
      ▼
coverage_reconcile.py      라운드 마감 게이트 (CVE실사·체이닝·스윕·축 전부 확인 후 PASS/FAIL)
```

> 왼쪽 메인 경로(`0 → triage → 1 → 3`)가 핵심이고, 나머지는 자동화가 가장 잘 놓치는 영역을 메우는 백스톱이다.

## 🎚️ 진단 모드

| 모드 | 트리거 문구 | 대상 출처 | 개수 | 특징 |
|---|---|---|---|---|
| **기본** | `"…진단해줘"` | wordpress.org 밴드 스캔 | 20 | 표면점수 순 정독(T1 8 + T2 12) |
| **VDP** | `"…vdp모드로 진단해줘"` | wordpress.org 밴드 스캔 | 10 | 최근 3년 내 업데이트만 · 대상 전부 서브에이전트 팬아웃 정독 |
| **mVDP** | `"mvdp모드로 진단해줘"` | Patchstack managed-VDP 디렉터리 | 10 | 밴드 질문 없음 · contributor XSS·IDOR·SSRF 등이 스코프 IN |
| **Wordfence** | `"워디펜스 모드로 진단해줘"` | wordpress.org 밴드 스캔 | 10 | Wordfence 수용 클래스만 사냥(클래스 × 권한 2축 심각도) |

- **밴드는 사용자의 결정이다.** 기본·VDP·Wordfence 모드는 범위가 없으면 진단을 시작하지 않고 먼저 묻는다
  (`pick_targets.py` 가 `--min`/`--max` 없이는 실행을 거부한다). mVDP 모드만 큐레이션된 고정 목록이라 예외.

## 🚀 빠른 시작

```bash
# 1) 협업자 변경 수신
git pull

# 2) 로컬 랩 기동 (최초 1회)
docker compose -f platforms/wordpress/target/docker-compose.yml up -d
bash scripts/bootstrap-wp.sh
#   WP http://localhost:8080  ·  phpMyAdmin :8081  ·  Mailhog :8025

# 3) 대상 선정 → 스캔 (밴드는 사용자가 지정)
python scripts/pick_targets.py --count 20 --min 1000 --max 10000 --random --seed 42 --auto

# 단일 플러그인 스캔
python scripts/scan_plugin.py contact-form-7

# 동적 확정(engine 3): 로컬 설치 후 실제 공격 재현
python scripts/verify_dynamic.py <slug> --classes ssrf,lfi,xss,broken_access_control

# 제출처 자격 판정 (설치수·벤더 자동 조회)
python scripts/venue.py --slug <slug> --type <타입> --privilege <역할> --cvss <점수>
```

## 🗂️ 프로젝트 구조

```
Claude_CVE_Lab/
├── core/knowledge/          생태계 공용 지식 (techniques · payloads · patches)
├── platforms/wordpress/     대상 생태계 (격리)
│   ├── target/              Docker 스택 (compose, 내부 SSRF 데모 서비스)
│   ├── knowledge/           결과 KB — findings/ · failed/ · sinks/ · sources/
│   ├── plugins/ themes/     다운로드한 대상 (gitignore — 재취득)
│   └── reports/             자동 스캔 로그 <slug>_<version>.md (+ _bulk_summary_*)
├── scripts/                 툴킷 — rt/ 엔진 + CLI · tests/ 회귀 테스트 · rounds/ 라운드 아티팩트
├── templates/poc/           제출 패키지 빈 골격
├── writeups/                공개 취약점 write-up
├── poc/                     확정 취약점 패키지 (gitignore — 로컬 전용)
├── CLAUDE.md                운영 규칙 · 랩 환경 · 협업 방식 (세션마다 자동 로드)
├── DIAGNOSIS_PROTOCOL.md    진단 절차 · 클래스별 판정 기준 · 에스컬레이션
└── POC_FORMAT.md            제출 패키지 규격 + 제출처 캐노니컬 스코프 원문
```

> `plugins/` · `themes/` · `poc/` · `snapshots/` 는 커밋하지 않는다(gitignore). `poc/` 는 미패치 0-day 를
> 담으므로 저장소는 **반드시 private 로 유지**한다.

## 📚 문서 — 어디부터 읽나

| 알고 싶은 것 | 파일 |
|---|---|
| **운영 규칙 · 랩 환경 · 협업 방식** | [CLAUDE.md](CLAUDE.md) |
| **진단 절차** — 5단계 흐름, 정독 체크리스트, 클래스별 판정 기준 | [DIAGNOSIS_PROTOCOL.md](DIAGNOSIS_PROTOCOL.md) |
| **제출 패키지 양식** — 4개 파일 규격 + 제출처 스코프 원문 | [POC_FORMAT.md](POC_FORMAT.md) |
| **툴킷** — 엔진 구성, 스크립트 사용법, verdict 체계 | [scripts/README.md](scripts/README.md) |
| **랩 스택** — Docker compose, 접속 정보 | [platforms/wordpress/target/README.md](platforms/wordpress/target/README.md) |

## ⚖️ 연구 범위 및 윤리

- 테스트 대상은 **본인 소유 로컬 Docker 환경**의 공개 배포본으로 한정한다.
- 타인이 운영하는 실제 서비스·스테이징·운영 서버·제3자 인프라는 **대상에 포함하지 않는다.**
- 배포 리포지토리 다운로드 시 대량 병렬·짧은 간격 반복 요청으로 인프라에 부담을 주지 않는다(순차·상식적 간격).
- 악용 가능한 결함은 공개 이전에 **책임있는 공개** 절차를 우선한다.
- 생성되는 Exploit/PoC 는 연구용 재현 코드이며, 운영 중인 제3자 사이트에 **실행하지 않는다.**

---

<div align="center">
<sub>본 프로젝트는 방어적 보안 연구 및 책임있는 공개를 목적으로 한다.</sub>
</div>
