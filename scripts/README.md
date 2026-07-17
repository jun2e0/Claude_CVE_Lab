# rt — Vulnerability Research Toolkit

대량 WordPress 플러그인/테마 취약점 스캔 파이프라인. 항상 최신 stable 버전을
받아오고, 2개의 독립 정적 엔진 + 동적 PoC로 **오탐/정탐을 교차검증**하며, 성공·실패
모두 `knowledge/`에 누적해 다음 스캔에서 참조(RAG)한다.

## 엔진 구성

| 엔진 | 파일 | 역할 |
|---|---|---|
| **engine 1 (메인)** | `rt/scanner.py` | 커스텀 taint-flow 스캐너 (정규식 기반, source→sink→sanitizer/guard). 넓게 잡고 diff 패치 제안 생성 |
| **engine 2 (교차)** | `rt/semgrep_engine.py` | Semgrep(Docker) AST/taint 분석. `docker/semgrep/rules/wp-taint.yml` 룰 사용. 독립된 2번째 판정 |
| **engine 3 (확정)** | `rt/verifier.py` | 두 엔진 결과 상관 + 로컬 Docker 대상 동적 PoC(reflected XSS / SQLi 에러 프로브) |
| **engine 4 (접근제어)** | `rt/authz.py` | 인가/접근제어 감사. 비인증 진입점(`wp_ajax_nopriv`/`protected=false`/`permission_callback=true`) + 민감 read/write + 누락된 guard → broken access control / 비번 우회 / 저권한 쓰기. taint(1·2)가 못 보는 "누락된 검사" 부류 전담 |

## 판정(verdict) 체계

| verdict | 의미 | 저장 위치 |
|---|---|---|
| `confirmed` | 동적 PoC로 실증됨 (정탐 확정) | findings.json |
| `likely_true_positive` | 두 정적 엔진 합의 + guard 없음 | findings.json |
| `likely_true_positive_semgrep` | semgrep만 탐지(interprocedural 추정) | findings.json |
| `inconclusive_authgated` | sink 도달하나 nonce/capability로 보호됨 | findings.json |
| `needs_review` | 커스텀 엔진만 탐지, 미확증 | findings.json |
| `authz_review` | engine4 접근제어 감사 탐지(비인증 진입점+민감동작+guard 없음) | findings.json |
| `likely_false_positive` | sanitizer가 taint 경로에 존재 → 오탐 | failed.json |

"교차검증": 각 후보는 최소 2개의 독립 방법(engine1 taint + engine2 semgrep, 가능 시 engine3 동적)으로 판정되며, 판정 근거는 각 엔트리의 `verification` 필드에 기록된다.

## 사용법

```bash
# --- 정적 스캔 (engine 1 + 2) ---
# 단일 플러그인 (항상 최신버전 자동 다운로드)
python scripts/scan_plugin.py contact-form-7
python scripts/scan_plugin.py some-plugin --no-semgrep   # engine2 생략

# 대량 스캔
python scripts/bulk_scan.py --popular 20                 # 인기 top 20
python scripts/bulk_scan.py --file slugs.txt             # 슬러그 목록 파일
python scripts/bulk_scan.py cf7 woocommerce wordpress-seo

# 다운로드만 (최신버전 확인/취득)
python scripts/fetch_plugin.py contact-form-7 --force

# --- 동적 확정 (engine 3) ---
# 1) 스캔한 그 버전을 로컬 Docker WP에 설치/활성화 + admin 비번 설정
bash scripts/install_target_plugin.sh wp-mail-smtp wordpress-seo
# 2) KB에 저장된 정적 후보를 로컬 대상에 대해 동적 검증 → 결과를 KB에 학습
python scripts/verify_dynamic.py wp-mail-smtp
python scripts/verify_dynamic.py wordpress-seo --classes lfi,ssrf
```

engine 3는 로컬 관리자로 로그인 → 진입점 자동 탐색(wp_ajax/admin-post/REST/admin
page) → nonce 수집 → 클래스별 프로브(reflected XSS / SQLi 에러 / open-redirect /
LFI 파일읽기 / SSRF 콜백 리스너)를 시도하고, `confirmed` / `not_confirmed`
(오탐 방향 증거) / `unreached`(진입점 미도달)를 KB에 기록한다. `not_confirmed`은
"안전 증명"이 아니라 자동 진입점으로는 재현 안 됨을 뜻한다(정직 표기).

## 출력물

- `reports/<slug>_<version>.md` — 플러그인별 리포트 (diff 형식 패치 제안 + 교차검증 근거 + Round Summary)
- `reports/_bulk_summary_*.md` — 대량 스캔 요약 표
- `knowledge/*.json` — 지식베이스 (findings/failed/sources/sinks/patches/payloads/...)

## 지식베이스(학습)

스캔 시작 시 `kb.prior_for_plugin()` / `kb.known_false_positives()`로 과거 사례를
로드한다. 동일 이슈는 fingerprint(plugin+version+file+line+class+sink)로 식별되어
**중복 저장되지 않고 갱신**된다(attempts++, history 기록). 기존 데이터는 삭제하지 않는다.

## 동적 PoC 안전장치

`rt/verifier.py`의 동적 프로브는 `_assert_local()`로 대상 호스트가
localhost/127.0.0.1/host.docker.internal 인지 검사한다. 그 외 호스트는 거부 —
제3자 실서비스 대상 실행을 코드 레벨에서 차단한다.

## 환경변수

| 변수 | 기본값 | 설명 |
|---|---|---|
| `RT_TARGET_URL` | `http://localhost:8080` | 동적 PoC 대상 (로컬 Docker WP) |
| `RT_DOWNLOAD_DELAY` | `2.0` | 다운로드 간 지연(초) — wp.org 부하 방지 |
| `RT_SEMGREP_IMAGE` | `semgrep/semgrep:latest` | engine2 이미지 |

## 한계 (정직하게)

- engine1은 파일 단위·주로 단일 라인 taint 추적 → 함수 경계를 넘는 흐름은 engine2(semgrep)가 보완
- 동적 자동화는 플러그인별 엔드포인트 매핑이 필요해, 대량 모드에서는 정적 2엔진 합의를 1차 기준으로 하고 상위 후보만 동적 확정으로 승격
- 정규식 특성상 engine1 단독은 과탐(over-report). 그래서 교차검증이 핵심.
