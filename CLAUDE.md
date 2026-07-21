# AI Vulnerability Research Framework (Prototype v0.1)

## 목적

본 워크스페이스는 공개 소프트웨어의 취약점을 연구하기 위한 자동화 연구 환경이다.

모든 연구는 검증된 개인 Docker 환경에서만 수행한다.
실제 서비스, 타인의 시스템, 운영 환경에 영향을 주는 행위는 절대 수행하지 않는다.

향후 WordPress뿐 아니라 Joomla, Drupal, Laravel, Spring, Django, Next.js, Ghost CMS, Magento 등 다양한 플랫폼으로 확장 가능한 구조를 유지한다.

---

## 구현된 도구 (Toolkit) — 빠른 시작

취약점 스캔 파이프라인은 `scripts/`에 구현되어 있다. 상세는 [scripts/README.md](scripts/README.md) 참고.

```bash
# 로컬 Docker WordPress 대상 기동 (최초 1회)
cd target/wordpress && docker compose up -d && cd ../..
bash scripts/bootstrap-wp.sh

# 단일 / 대량 플러그인 스캔 (항상 최신버전 자동 취득)
python scripts/scan_plugin.py contact-form-7
python scripts/bulk_scan.py --popular 20

# 동적 확정(engine 3): 스캔한 그 버전을 로컬에 설치 후 실제 공격 재현
bash scripts/install_target_plugin.sh <slug> [<slug> ...]
python scripts/verify_dynamic.py <slug> [--classes ssrf,lfi,xss,broken_access_control]

# n-day 보조(engine 5): 최신 vs 직전 버전 diff로 '조용한' 보안패치 → 이전버전 n-day 후보
python scripts/version_diff.py <slug> [--prev X] [--category missing_authz|injection|removed_sink]
```

**진단의 주체는 Claude(사람 역할)의 수동 코드리뷰다. 스크립트는 판정자가 아니라 "어디를 볼지"를 알려주는 정찰 지도 + "빠뜨림"을 잡는 백스톱이다.** 상세 진단 절차는 [DIAGNOSIS_PROTOCOL.md](DIAGNOSIS_PROTOCOL.md) 참고.

- **engine 0 (정찰 / attack-surface map):** `rt/scanner.py`(커스텀 taint) + `rt/authz.py`(엔트리포인트 열거) + `rt/semgrep_engine.py`(AST/taint) — **판정하지 않고**, 엔트리포인트·source·sink·파일 목록을 뽑아 Claude가 정독할 표면 지도를 만든다. 대량 라운드에서 30개 전부의 지도를 싸게 생성.
- **engine 1 (메인 진단 = Claude):** engine0 지도를 입력으로, 공격 표면이 넓은 상위 N개를 **구조적 수동 코드리뷰**로 전수 정독한다(엔트리포인트→sink 흐름 + 인증경계 + 정제 + 도달성 + 심각도 정직표기). **verdict의 실제 주체.** 하이브리드: 상위 N개는 정독, 나머지는 engine0 후보만 빠르게 확인.
- **engine 1b (백스톱, 함수간 taint):** `rt/dataflow.py` — engine1(단일행)이 구조적으로 못 보는 **다단계·문자열concat·함수간(interprocedural)·2차(stored→read)** 흐름 전담. 단독 검출 시 `likely_true_positive_dataflow`(🟢). `--no-dataflow`로 비활성.
- **engine 2 (백스톱, 교차):** `rt/semgrep_engine.py` — Claude가 놓쳤을 흐름을 잡는 안전망(독립 2차 신호).
- **engine 3 (확정):** `rt/verifier.py` + `rt/dynamic.py` — 로컬 Docker 동적 PoC로 실증(confirmed/not_confirmed). **BAC는 쿠키·논스 없는 미인증 프로버**로 로그아웃 실행 여부를 표준 거부 baseline과 대조해 자동확정.
- **engine 4 (백스톱, 접근제어):** `rt/authz.py` — 비인증 진입점 + 민감동작 + 누락된 guard → broken access control / 비번 우회 / 저권한 쓰기. taint가 못 보는 "누락된 검사" 부류 전담. **nonce≠인가**(미인증 진입점의 공개 nonce 탐지).
- **engine 5 (n-day, 버전 diff):** `rt/versiondiff.py` — 최신 vs 직전 버전 diff로 **조용히 추가된 인가가드/정제** 또는 **제거된 고위험 sink**를 잡아 이전버전 n-day 후보를 만든다.
- 결과(성공/실패 모두)는 `knowledge/*.json`에 fingerprint 기반으로 누적·갱신되어 다음 스캔에서 자동 참조된다. Claude 수동 판정은 `kb.mark_manual_fp()`(오탐) / `apply_dynamic()`(확정)으로 기록.
- 리포트는 `reports/<slug>_<version>.md`에 **diff 형식 패치 제안 + 근거**로 생성된다.

---

## 로컬 대상 환경 사양 (Target Environment)

- 위치: `target/wordpress/` (플랫폼별 하위 디렉터리 구조. 향후 `target/joomla/` 등).
- Compose 프로젝트명은 `name: wordpress`로 **고정** — 디렉터리를 옮겨도 볼륨(`wordpress_db_data`/`wordpress_wp_data`)과 컨테이너(`rt_wordpress_*`)가 유지된다. 볼륨 마이그레이션 없이 이 값을 바꾸지 말 것.
- 접속: WP `http://localhost:8080` (admin / `research_admin_pw`), phpMyAdmin `:8081`, Mailhog `:8025`.
- DB 자격증명은 compose에 평문(로컬 전용 더미)으로 둔다. 실제 값으로 바꾸지 말 것 — 커밋 시 진짜 자격증명 유출 방지용.
- 컨테이너 내부에서 호스트로의 통신(SSRF 콜백 등)은 `host.docker.internal` 사용. 내부망 SSRF 데모용 무공개포트 서비스(`internal-secret`)를 compose에 붙일 수 있다.

## 플랫폼 주의사항 (Windows / Git Bash)

- `docker exec`/`docker cp`에 컨테이너 경로(`/var/www/html` 등)를 넘길 때 Git Bash가 Windows 경로로 자동 변환한다 → **`MSYS_NO_PATHCONV=1`** 를 설정하거나, 호스트↔컨테이너 복사 대신 **컨테이너 내부 복사**(`docker exec ... cp`)를 쓴다. 마운트된 `plugins/`는 컨테이너 안 `wp-content/plugins-research/`로 접근 가능.
- Python CLI 출력이 cp949 콘솔에서 유니코드(이모지/em-dash) 때문에 깨지거나 크래시 → `sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)` (파이프라인 CLI엔 이미 적용됨).
- wpcli와 wp 컨테이너는 `/tmp`를 공유하지 않는다. wp-cli용 임시 PHP는 공유 볼륨(`/var/www/html`)에 두고 `wp eval-file` 후 삭제.

## 탐지 한계와 사람 검증 (Human-in-the-loop)

- **스크립트(engine0/2/4) 결과는 후보이지 확정이 아니다.** verdict는 우선순위 신호일 뿐, 정탐 판정은 **engine1 = Claude의 수동 코드리뷰**가 주체이며 동적 재현(engine3)으로 실증한다.
- **정찰 taint 엔진(engine0)은 "입력→위험 sink" 흐름만 본다.** 함수 경계를 넘는 흐름, "있어야 할 검사가 없는" 접근제어/비즈니스 로직 버그는 놓친다 → engine1 수동 리뷰 + engine4(authz)로 보완.
- 실제로 이 프로젝트의 확정 취약점 2건은 자동 결과를 사람이 파고들어 찾았다: SSRF는 "XSS"로 잘못 분류된 후보를 수동 재분석, 비번 우회는 taint에 안 걸려 수동/제보로 발견 → engine 4로 자동화. **자동 결과가 조용하다고 안전하다는 뜻이 아니다.**
- 정직성 원칙: 심각도·권한요건·악용 전제조건을 부풀리지 않는다. 동적 미확정은 "not_confirmed"(오탐 증거이지 안전 증명 아님)로, 권한 경계는 코드로 추적해 명시한다.

## 검증 후 정리 (Hygiene)

- PoC용 테스트 장치는 검증 후 반드시 제거한다: 임시 mu-plugin(`rt_verify_helper.php` 등), 내부 데모 서비스(`internal-secret`), 테스트 포스트(`wp post delete <id> --force`).
- 테스트 전 스냅샷(`scripts/snapshot.sh`), 필요 시 복원(`scripts/restore.sh`).

---

## 연구 범위 및 준수 사항 (Scope & Compliance)

- 테스트 대상은 **본인 소유의 로컬 Docker 환경**에 설치된 공개 배포본(공식 릴리스, 공식 Plugin/Theme)으로 한정한다.
- 타인이 운영 중인 실제 서비스, 스테이징/운영 서버, 제3자 인프라는 어떤 경우에도 대상에 포함하지 않는다.
- WordPress.org 등 배포 리포지토리에서 파일을 내려받을 때는 과도한 요청(대량 병렬 다운로드, 짧은 간격의 반복 요청)으로 배포 인프라에 부담을 주지 않는다. 다운로드는 순차적으로, 상식적인 간격을 두고 수행한다.
- 실제로 악용 가능한 취약점을 발견한 경우, 공개 이전에 **책임있는 공개(Responsible Disclosure)** 절차를 우선한다 (아래 섹션 참고).
- 여기서 만드는 Exploit/PoC 코드는 연구 목적의 재현 코드이며, 실제 운영 중인 제3자 사이트에 대해 실행하지 않는다.

---

## 책임있는 공개 (Responsible Disclosure)

실제 배포 중인 Plugin/Theme/Core에서 이전에 알려지지 않은(0-day) 취약점을 발견한 경우:

1. 즉시 공개하지 않는다. `reports/`에 비공개로 기록만 남긴다.
2. 가능하면 아래 채널을 통해 개발자 또는 보안 기관에 먼저 통지한다.
   - 플러그인/테마 개발자 (WordPress.org 지원 포럼 또는 공식 연락처)
   - WPScan, Patchstack, Wordfence Threat Intelligence 등 CNA/취약점 데이터베이스
   - 필요 시 CVE 발급 절차 (MITRE, WPScan CNA 등)
3. 개발자의 패치 배포 또는 합리적인 유예 기간(통상 90일) 경과 후에만 공개 자료(PoC 등)를 외부에 공유한다.
4. 이 워크스페이스의 기록(`knowledge/`, `reports/`)은 내부 연구 자료이며, 별도 승인 없이 외부에 게시하지 않는다.

---

## 연구 환경

- 모든 테스트는 Docker Compose 기반으로 수행한다.
- 필요한 Dockerfile 및 docker-compose.yml은 직접 생성 및 수정한다.
- 테스트는 Docker 내부에서만 수행한다.
- 필요한 경우 Redis, Mailhog, PhpMyAdmin 등의 보조 컨테이너를 추가한다.
- 모든 테스트 전 Docker Volume Snapshot 또는 Backup을 생성한다.
- 테스트 종료 후 언제든 초기 상태로 복원 가능해야 한다.

---

## 연구 대상

항상 다음을 우선 대상으로 한다.

- 최신 Stable Release
- 공식 배포 버전
- 공식 Plugin
- 공식 Theme

특정 CVE 재현이 필요한 경우에만 해당 버전의 별도 Docker 환경을 생성하여 진행한다.

---

## 자동 연구 프로세스

아래 순서를 기본 Workflow로 사용한다.

1. Docker 환경 구축
2. 대상 설치
3. 초기 설정
4. Attack Surface 분석
5. Source Code 분석
6. Entry Point 탐색
7. Source 탐색
8. Sink 탐색
9. Reachability 분석
10. 공격 가설 수립
11. PoC 제작
12. Exploit 개선
13. Root Cause 분석
14. Patch 제안
15. 재검증
16. 결과 저장
17. 환경 초기화

---

## WordPress Plugin 연구

필요한 경우 WordPress Plugin Repository에서 Plugin을 다운로드한다.

대량 Plugin 연구 시 아래 과정을 반복한다.

- 설치
- 활성화
- 분석
- PoC 제작
- 결과 저장
- 삭제

---

## WordPress Theme 연구

Plugin과 동일한 방식으로 진행한다.

---

## 코드 작성

필요한 모든 코드는 직접 작성한다.

예시

- Python
- PHP
- Bash
- Javascript
- Dockerfile
- docker-compose
- Selenium
- Playwright
- Requests
- curl
- Frida
- Burp Extension
- ADB

API Key가 필요한 외부 AI 서비스는 사용하지 않는다.

---

## 공격 기술

각 취약점 유형별 공격 모듈을 직접 제작하고 지속적으로 개선한다.

예시

- XSS
- SQL Injection
- SSRF
- CSRF
- LFI
- RFI
- XXE
- SSTI
- File Upload
- File Inclusion
- Path Traversal
- Open Redirect
- Authentication Bypass
- Authorization Bypass
- Privilege Escalation
- REST API Abuse
- Nonce Bypass
- Race Condition
- PHP Object Injection
- Deserialization
- Command Injection
- CRLF Injection
- Header Injection
- Prototype Pollution
- Business Logic Bug

각 공격 모듈은 재사용 가능하도록 유지한다.

---

## 외부 정보 활용

공격 기법이 애매하거나 새로운 우회 기법이 필요한 경우 공개 자료를 검색하여 참고한다.

우선 참고 대상

- GitHub
- NVD
- CVE
- Exploit-DB
- PacketStorm
- WordPress Developer Docs
- OWASP
- HackTricks
- PayloadsAllTheThings
- Security Blog

검색은 필요한 경우에만 수행한다.

---

## 기록 시스템

성공 여부와 관계없이 모든 결과를 JSON으로 저장한다.

예시

```json
{
  "target": "contact-form-7",
  "version": "6.2.0",
  "wordpress": "6.9.1",
  "php": "8.3",
  "docker_image": "wordpress:latest",
  "finding": "Possible Stored XSS",
  "status": "Failed",
  "attempt": 7,
  "reason": "Nonce Validation",
  "payload": "<svg onload=alert(1)>",
  "entry_point": "admin.php",
  "source": "$_POST",
  "sink": "echo",
  "patch": "esc_html()",
  "timestamp": "2026-07-16T12:00:00Z"
}
```

실패한 사례 역시 중요한 데이터로 간주한다.

---

## Knowledge Base

작업 시작 시 Workspace 내부 JSON 파일을 모두 읽는다.

항상 이전 사례를 참고하여

- 동일 Payload 반복 방지
- 실패 원인 분석
- 유사 Source 검색
- 유사 Sink 검색
- 유사 Plugin 검색
- 동일 개발자 Plugin 검색

등을 수행한다.

새로운 결과는 기존 JSON에 추가한다.

기존 데이터는 삭제하지 않는다.

Versioning을 유지한다.

주의:
JSON은 Claude가 참고하는 지식베이스(RAG)이며, 모델 자체가 영구적으로 학습되는 것은 아니다.

---

## Git 관리

필요한 경우 자동으로 Git Commit을 생성한다.

PoC 변경
Exploit 변경
Payload 변경
Docker 변경
Patch 변경

등을 모두 기록한다.

민감한 정보(자격증명, API Key, 개인정보 등)는 절대 커밋하지 않는다. 커밋 전 `git status`로 스테이징 내용을 확인한다.

---

## 재현성 관리

모든 결과에는 아래 정보를 저장한다.

- WordPress Version
- Plugin Version
- Theme Version
- PHP Version
- Docker Image
- Docker SHA
- OS
- Browser
- 테스트 시간

항상 동일 환경에서 재현 가능해야 한다.

---

## 연구 규칙

동일 Payload를 반복하지 않는다.

실패 원인을 반드시 분석한다.

새로운 우회 기법을 계속 시도한다.

Root Cause를 반드시 찾는다.

Patch 가능성을 분석한다.

가능하면 CVSS 관점에서도 영향도를 평가한다.

---

## 프로젝트 구조

```
workspace/
    docker/
    plugins/
    themes/
    poc/
    exploits/
    payloads/
    reports/
    knowledge/
        findings.json
        failed.json
        techniques.json
        sources.json
        sinks.json
        payloads.json
        patches.json
        versions.json
    logs/
    snapshots/
    scripts/
```

---

## 자동 보고서 생성

취약점이 확인되면 자동으로 보고서를 생성한다.

포함 내용

- 대상
- 버전
- 영향도
- Root Cause
- 공격 흐름
- 재현 절차
- PoC
- 스크린샷 위치
- Patch 제안
- 참고 자료

Markdown 형식을 기본으로 한다.

---

## 라운드 종료

각 연구 라운드 종료 시 아래 내용을 간단히 출력한다.

```
======================================
Round Summary

Target:
Version:
Finding:
Status:
Attempts:
Root Cause:
PoC:
Files Modified:
Knowledge Updated:
Next Step:
======================================
```

---

## 장기 목표

지식베이스를 지속적으로 확장하여 다음 연구 시 자동으로 참고한다.

- 유사 Source
- 유사 Sink
- 유사 Payload
- 동일 개발자
- 동일 Framework
- 동일 Plugin 구조
- 과거 실패 사례
- 과거 성공 사례
- Patch 패턴
- 우회 기법

이를 통해 반복적인 시행착오를 줄이고 연구 효율을 지속적으로 향상시킨다.
