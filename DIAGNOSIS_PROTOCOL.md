# DIAGNOSIS_PROTOCOL — Claude = 1차 진단 (5단계 하이브리드 · 2티어 전수 정독)

"대량 스캔해줘" 요청 시 따르는 절차. **취약점 판정의 주체는 Claude의 수동 코드리뷰**이고, 스크립트(`scanner.py`/`semgrep`/`authz.py`)는 정찰·백스톱이다.

핵심 전제(정직성): 스크립트가 조용해도 안전 증명이 아니다. 정독하지 못한 대상은 "정독 안 됨(shallow)"으로 정직하게 표기한다. **가능한 한 많이 Claude 깊이로 정밀 진단하는 것을 목표**로 하되, 못 본 부분은 명시한다.

**⛔ 시작 조건:** 요청에 **활성 설치수 밴드가 없으면 아무것도 시작하지 않고 먼저 묻는다**(§1단계).
밴드는 사용자의 결정이며 기본값·추측·"지난번과 같이"는 금지다.

**실행 방식(자율 완주 — 밴드를 받은 뒤부터):** 대량 스캔 요청 시 **중간에 취약점 후보가 나와도 멈추지 않는다.** 자동 스캔(전수) → **T1/T2 수동 정독 전부** → 유망 후보 **로컬 동적확정(engine3)** 까지 끝까지 수행한 뒤 **마지막에 한 번만 통합 보고**한다(중간 체크인·후보별 중단 X). 단, **외부 제출·책임있는 공개·비로컬 대상**은 사용자 확인이 필요하다(로컬 Docker 동적확정은 자율 수행 가능).

---

## 커버리지 규율 — 티어를 recon으로 대체하지 말 것 (2026-07-22 회고)

저(低)설치 대역(5k~50k) 무작위 라운드에서 실제로 저지른 이탈. **재발 방지용 규칙:**

1. **⭐ T3(정찰만)는 폐지됐다 — 이제 라운드의 모든 대상이 읽힌다 (사용자 지시 2026-07-30, 실적 근거).**
   확정 110건을 티어별로 갈라보니 **T1 62건(칸당 ~10.3) · T2 29건(칸당 ~2.6) · T3 0건**이었다. T3 는
   라운드마다 15칸을 쓰면서 확정 0건이었다(정직 표기: "안전했다"가 아니라 **"안 읽었다"**). 그래서
   **T1 8 / T2 12 = 20개**로 바꾸고 **정찰만 남는 칸을 없앴다.**
   - `triage.py` 의 tier 3 은 더 이상 커버리지 등급이 아니다. 리뷰 플랜은 두 경우를 **분리해서** 찍는다:
     **후보 0(=`Entry-point sweep only`)** → 읽을 후보가 없을 뿐이므로 `guard_sweep --sensitive` 로
     미인증 진입점을 훑고 그 핸들러는 읽는다(표면 0.0 이 "안전"이 아니다 — mercadopago 가 0.0 이었다).
     **버킷 초과(=`⚠ NOT COVERED`)** → 후보가 있는데 읽을 칸이 없는 것이므로 **미독으로 표기**하고
     `--tier1/--tier2` 를 올리거나 대상 수를 줄인다. **커버리지로 보고하지 않는다.**
   - 여전히 유효한 원칙: 표면점수가 낮다고 정독을 건너뛰지 말 것. 오늘 확정 2건(hide-my-wp 6.75,
     reviews-feed 6.75)은 **표면 순위 7·8위**였고 최상위 seraphinite(79.5)·ad-inserter(64.5)는 0건이었다.
2. **진입점 열거를 `wp_ajax_nopriv` grep으로 좁히지 말 것.** 미인증 처리를 **커스텀 `init`/`template_redirect`/`wp`/rewrite 훅의 `$_GET/$_POST`**로 하는 플러그인이 흔하다(§1·체크리스트 A에 이미 명시). nopriv만 보면 이 표면이 통째로 사각지대가 된다.
3. **스스로 "고위험"이라 지목한 대상은 recon 신호 유무와 무관하게 반드시 리뷰한다.** (실패 사례: onelogin-saml-sso를 "SAML 인증우회 고위험"이라 지목해놓고 nopriv grep에 안 떴다는 이유로 건너뜀 → 표면상 T1급인데 미리뷰.)
4. **이름 기반 우선순위 금지.** 헤더/구조를 먼저 확인하라(사례: `mailster`를 "뉴스레터 SQLi"로 지목했으나 실제는 admin 전용 "Compatibility Tester"였음).
5. **절차를 바꾸면 리포트에 명시한다.** 조용한 방법 전환은 커버리지 저하를 숨긴다.
0-b. **⛔ "0 건" 을 결과로 받아들이기 전에, 그 도구가 실제로 완주했는지 확인한다 (2026-07-27).**
   **조용한 0(silent zero)** 은 이 프로젝트에서 가장 위험한 실패 모드다. 원인 유형: `.gitignore` 존중(Grep 툴 → plugins/ 안 보임), 도구 버그(진입점 0→14), 타임아웃 미완주(죽은 grep 이 빈 출력), CRLF(`\r` 때문에 경로 매칭 전부 실패).
   **0 이 나오면 반드시:** (1) **양성 대조군** — 반드시 있어야 할 것을 같은 도구로 세본다, (2) **완주 카운터** 확인(진행 안 찍는 도구의 0 은 못 믿는다), (3) `_slugs_*.txt` 에 `tr -d '\r'` 선행, (4) 큰 트리는 셸 `grep -r` 대신 Python 워커.
   **리포트에 "0건" 을 적을 땐 "무엇으로 어떻게 세었는지" 를 같이 적는다.**
0. **⛔ 라운드를 닫기 전에 `coverage_reconcile.py` 를 반드시 돌린다. 이건 선택이 아니다 (2026-07-27 실패로 0번 규칙 승격).**
   ```bash
   python scripts/coverage_reconcile.py --slugs-file scripts/_slugs_<round>.txt
   ```
   **리포트는 이 게이트의 출력으로 쓴다. 기억으로 쓰지 않는다.** 2026-07-27 라운드에서 이 게이트를
   건너뛰고 기억으로 리포트를 썼더니 **"22개 후보 전부 정독"** 이라 적혔는데 실제 게이트는
   **`FAIL (UNREAD=40)`** 이었다(실제로 읽은 건 8건). 사용자가 "정말 다 본 거냐"고 묻고 나서야 드러났다.
   - **기억으로 쓴 커버리지는 자기에게 유리하게 써진다.** 이건 성실성 문제가 아니라 구조 문제이므로
     기계 출력으로 대체한다.
   - 이 라운드의 다른 두 이탈(§H-7 을 선택기로 오용, 새 도구의 침묵을 커버리지로 착각)도
     **게이트만 돌렸으면 전부 그 자리에서 걸렸다.**
   - `UNREAD>0` 이면 라운드는 **안 끝난 것**이다. 각 건을 읽고 `kb.mark_manual_fp(target,file,line,reason)`
     로 사유와 함께 닫아야 PASS 가 된다.
6. **flagged sink의 enclosing 함수/핸들러는 "정의부터" 읽어라(싱크 줄부터 X).** 인증 게이트(`check_ajax_referer`/`current_user_can`/`wp_verify_nonce`)는 보통 함수 **최상단**에 있다. 스캐너가 준 줄번호부터만 읽으면 그 위의 게이트를 놓쳐 **과대판정(FP를 실제로 오인)**한다. (실패 사례 2026-07-23 라운드18: related-posts-for-wp 반영 XSS를 `content()` 본문 `:110`부터 읽어 "edit_posts 반영 XSS"로 과대판정 → 동적검증에서 함수 `:51`의 `wp_verify_nonce(NONCE_INSTALL)` 게이트 발견, 실제로는 nonce로 막혀 exploit 불가. 반대 실패도 있음: 게이트가 "있는 줄 알았는데" 실제로 없었던 wp-linkedin `update_dont_share`는 확정.) **애매하면 동적검증으로 결론낸다** — code review 과대/과소판정을 잡는 최종 심판은 engine3.
   **⚠ 이 규칙은 `grep -A N` 에도 그대로 적용된다 (2026-07-27 실측).** 가드 확인용으로
   `grep "function X" -A 10` 을 돌리면 **창 밖의 가드를 못 봐서 "가드 없음"이라는 거짓 결과**가 나온다.
   `serbian-transliteration` 의 `permalink_transliteration`(사이트 전체 퍼머링크 재작성)을 그렇게 훑어
   "무가드"로 판단했는데, `wp_verify_nonce` 가 함수 시작 **+11줄**에 있었다 — 하마터면 없는 취약점을
   보고할 뻔했다. **가드 판정은 창을 자르지 말고 함수 끝까지 읽거나 `guard_sweep.py`(중괄호 균형으로
   본문 전체를 잡는다)를 쓴다.**

---

## 5단계 흐름

```
1. 조사·선정        대상 20개 확정 + 자동 정찰(전수) + triage.py 공격표면 점수 → 2티어 배분(T1 8/T2 12)
2. 정밀 분석         T1(상위 ~5, 전체 정독) + T2(다음 ~10, 흐름 슬라이스)를 Claude가 수동 정독 (authz 포함)  ← verdict 주체
3. 대량 자동 스캔    전수 → scanner.py+dataflow.py+authz.py+precision.py (T3 폐지: 자동만 남는 대상 없음)
4. Semgrep 교차검증  전체 → semgrep SAST 독립 2차 신호
5. 최종 수동 교차검증 후보 + T1/T2 발견 최종 확정/기각 → 동적 PoC(BAC 미인증 자동확정) → CVE/공개
(+) n-day 보조       version_diff.py — 최신버전이 '조용히' 고친 보안패치를 diff → 이전버전 n-day 후보
```

각 단계 상세:

### 1단계 — 조사·선정 (대상/개수 + 접근제어 신호)
- **⭐⭐ 사용자가 설치수 밴드를 말한다 → 그 값을 그대로 넣고 `--auto` (사용자 지시 2026-07-30):**
  ```
  python scripts/pick_targets.py --count 20 --min <사용자값> --max <사용자값> --random --seed <N> --auto
  ```
  **`--count` 는 20 이다** — 읽기 버킷이 T1 8 + T2 12 = 20 이고 T3(정찰-only)는 2026-07-30 폐지됐다.
  30을 뽑으면 10개가 `⚠ NOT COVERED`(미독)로 남는다. 더 보려면 `--tier1`/`--tier2` 를 같이 올린다.
  `--auto` 가 밴드로부터 인테이크·페이지예산·풀고갈 대응을 정한다(하한 ≥1000 → band-scan / 그 아래 →
  browse=updated / 풀 미달이면 "우리 스캔 이후 갱신된 것"으로 톱업하고 그 사실을 출력). **밴드를 내가
  고르지 않는다 — 사용자가 말한 값이 항상 우선한다.** 톱업이 발동하면 그 출력 한 줄을 라운드 리포트에 옮긴다.
- **⛔ 사용자가 밴드를 말하지 않았으면 여기서 멈추고 묻는다 (사용자 지시 2026-07-30).**
  기본값으로 대신 돌리지 않는다. `pick_targets.py` 도 `--min`/`--max` 없이는 **실행을 거부**한다.
  물어볼 문장: *"진단할 활성 설치수 범위를 알려주세요 (예: 5000~50000)."*
  → 5단계 흐름의 "자율 완주"는 **밴드를 받은 다음부터** 적용된다.
  `--seed` 는 재현용으로 매 라운드 박는다. 다르게 하려면 **사용자가 지시할 때만** 바꾼다.
  - ⚠ **`--browse popular` / `top-rated` 는 이 프로젝트의 기본 선택지가 아니다.** `browse` 는 wordpress.org API 가 갖는 4값 enum(`updated|new|popular|top-rated`)이라 스크립트가 그대로 노출할 뿐이고, **`pick_targets.py` 자신의 설계 주석이 "hardened mega-popular 말고 감시가 적은 중간 설치대역을 노려라"** 라고 못박고 있다. 인기 상위는 이미 털린 하드닝된 대상이라 수율이 낮다. 옵션 나열할 때 이걸 동등한 선택지처럼 제시하지 말 것.
- (참고) `pick_targets.py --min <installs>` 의 카테고리 인테이크 모드는 `--all` 이전의 구방식이다.
- **공격 표면 열거**(전체 대상): `wp_ajax_nopriv_`·`wp_ajax_`·`register_rest_route`·`admin_post_(nopriv_)`·`add_shortcode`·업로드·프론트 훅 개수 + 코드량.
- **접근제어 신호 동시 수집**: `authz.py` 를 이 단계에 같이 돌려 "미인증 진입점 + 민감 동작 + 누락 guard"를 뽑는다 → 2단계 대상 선정·정밀분석에 바로 쓴다. (authz를 후행 엔진이 아니라 1·2단계에 통합)
- 산출: **진단 대상 집합 + 2티어 배분.** `triage.py`가 공격표면 점수(미인증 BAC·함수간 흐름·고위험 sink에 가중)로 랭킹 → **T1(전체정독) 8 · T2(흐름슬라이스) 12 = 20개 전부**. 기본값이 그 둘이고(`bulk_scan --tier1 8 --tier2 12`), **표면 0 은 쿼터 채우려 승격하지 않되 "미독"도 아니다** — `guard_sweep --sensitive` 대상이 된다. 대상 수를 20보다 늘리면 초과분이 리뷰 플랜에 **`⚠ NOT COVERED`** 로 찍힌다(그게 정직한 표기다).

### 2단계 — 정밀 분석 (T1 전체정독 + T2 흐름슬라이스, 주체 = Claude)
스캐너 후보를 기다리지 않고 **소스부터 먼저 사냥**한다. 깊이는 티어별로 다르게:
- **T1 (상위 ~5, 전체 정독):** 아래 §정밀 진단 체크리스트로 **모든 취약점 클래스를 전수** — 진입점→sink 흐름 + 인증경계 + 로직까지.
- **T2 (다음 ~10, 흐름 슬라이스):** 각 sink/authz 후보를 **진입점→정제→sink→가드** 한 줄기로만 정독(전체 파일 X, sink 한 줄만도 X — 악용 가능 여부는 sink 주변에서 결정되므로).

taint 계열 + 접근제어 계열을 한 진입점에서 동시에 본다. authz(누락된 검사)는 이 단계의 한 축.

### 3단계 — 대량 자동 스캔 (전수; 자동만 남는 대상은 없다)
자동 정찰은 **전수**에 돌아간다. T3 폐지 이후 "자동 결과만 믿는 대상"은 없다 — 후보가 있으면 T1/T2 에서 읽고, 후보가 0이면 `guard_sweep --sensitive` 로 미인증 진입점을 훑는다. 두 taint 엔진으로 후보 생성:
- `scanner.py`(engine1, 단일행 regex taint) — 파일 로컬·한 줄 흐름.
- `dataflow.py`(engine1b, **함수간·다단계·2차** taint) — engine1이 구조적으로 못 보는 흐름 전담(아래 §dataflow).

두 엔진 + semgrep 결과는 **`cross_verify`로 교차**되고 **`precision.py` 후처리**로 반복 오탐이 자동 억제된다(아래 §precision). engine1b만 단독으로 잡은 건은 `likely_true_positive_dataflow`(🟢) verdict로 별도 표기 — 단일행 엔진이 절대 못 보는 함수간 흐름이라는 뜻이므로 5단계에서 우선 검토.

### 4단계 — Semgrep 교차검증 (전체)
`semgrep_engine.py` 로 전체(2단계 포함)에 독립 2차 신호. 2·3단계 결과와 교차 → Claude가 놓쳤을 흐름을 잡는 안전망.

### 5단계 — 최종 수동 교차검증 (주체 = Claude)
3·4단계 후보 + 2단계 발견을 **최종 확정/기각**. 정탐 의심 건은 로컬 Docker 동적 PoC(`verifier.py`/engine3)로 실증 → `Confirmed` 승격 → 기존 CVE 조회 → VDP 수용성 판단 → 책임있는 공개.

---

## 우선순위 — 어느 플러그인을 T1/T2로 (§1 · `triage.py` 표면점수가 인코딩)

`authz.py` + 공격표면 열거에서 **미인증 노출**이 큰 순:
- **미인증 진입점** (`wp_ajax_nopriv_*`, REST `permission_callback=>__return_true`, 공개 폼, `template_redirect`/`init`의 `$_GET/$_POST`) — **최고 가점**
- **저권한 진입점** (subscriber/contributor `wp_ajax_*`, 숏코드, 프론트 폼)
- 위험 sink 밀도 (직접 SQL 조립, 변수 `include/require`, 변수 `file_get_contents/readfile`, `unserialize`, taint 호스트 `wp_remote_*`, `move_uploaded_file`, `system/exec`)
- 파일/업로드/임포트·익스포트 기능
- **감점**: 벤더 코드뿐(freemius/CMB2/Redux), 관리자 전용 UI만, 코드량 극소

---

## 정밀 진단 체크리스트 — 2단계에서 각 대상에 (전 취약점)

### A. 엔트리포인트 전수 열거 (신뢰 경계부터)
| 진입점 | 찾기 | 신뢰 경계 |
|---|---|---|
| AJAX(비인증) | `wp_ajax_nopriv_` | **미인증** ← 최우선 |
| AJAX(인증) | `wp_ajax_` | 저권한(로그인) — nonce/cap 확인 |
| REST | `register_rest_route` | `permission_callback` (`__return_true`=미인증) |
| admin-post | `admin_post_nopriv_` / `admin_post_` | 미인증 / 인증 |
| 프론트 훅 | `init`,`template_redirect`,`wp_loaded`의 `$_GET/$_POST/$_REQUEST` | 미인증 |
| 숏코드 | `add_shortcode` | 저자+ / 방문자 |
| 관리자 페이지 | `add_menu_page/add_submenu_page` 의 **capability 인자** | 보통 `manage_options` |

### B. 각 진입점: 입력 → sink 흐름 추적 (taint 계열)
- 입력이 어떤 sink에 닿나? **함수 경계를 넘어** 추적.
- 경로상 정제/이스케이프: `sanitize_*`, `esc_*`, `$wpdb->prepare`, `absint/intval`, 화이트리스트(`in_array`,`array_key_exists`,`switch`), 정규식 필터, **by-ref 정제**(`sanitize::ip($x)`).
- 파일 최상단/함수 초입 **전역 가드**(초입 `preg_match→wp_die`).
- `wp_remote_*` 목적지가 **상수/리터럴이면 SSRF 아님**.

### C. 접근제어 감사 (authz 계열 — B와 동시에)
- 같은 진입점에서 "이 동작에 필요한 권한 검사가 **있나?**"를 함께 판정.
- `nopriv`인가 / nonce만인가(미인증엔 공개토큰) / capability(`current_user_can`) 있나 / **소유권**(`author==get_current_user_id()`, `edit_post`) 있나.
- 클래스: **Broken Access Control / Missing Authorization · AuthN/AuthZ Bypass · Privilege Escalation · Nonce Bypass · IDOR · CSRF · Business Logic/Race**.

### D. 취약점 클래스 전수 대조 (CLAUDE.md)
XSS(reflected/stored) · SQLi · SSRF · LFI/RFI/Path Traversal · SSTI · File Upload(확장자/mime 우회→RCE) · POI/Deserialize · Command Injection · CRLF/Header Injection · Open Redirect · **+ C의 접근제어 계열 전부**.

### E. 도달성 & 악용 전제 확정
- 실제 실행되는가?(죽은 코드·미등록·미정의 핸들러 아님) · 최소 권한을 코드로 추적 · 전제조건(설정 on, 데이터 존재).
- **E-1. "벤더가 지원하는 구성"에서 도달하는가 — 랩이 우연히 가진 구성이 아니라.** 임팩트 분기가 `if` 안에 있으면 그 조건이 *정상 설치*에서 참인지 확인한다. readme/FAQ의 "이 플러그인은 X 테마에서만 제대로 동작한다" 류 문장이 결정적 단서다.
  (실패 사례 2026-07-24 라운드21: solace-extra `install_and_activate_theme` 를 CVSS 8.1 로 올렸는데, `switch_theme()` 가 `if (!(template==='solace' || stylesheet==='solace'))` 안에 있고 README FAQ 는 "Solace 테마에서만 제대로 동작"이라 **정상 설치에선 무효과**였다. 랩이 `twentytwentyfive` 라서 터진 것 → 6.4 로 하향, Patchstack 스코프에서 제외. **비지원 구성에서만 성립 = 사실상 AC:H = Patchstack 명시 리젝.**)
- **E-2. 응답코드로 실행 여부를 판정하지 말 것 — 상태로 판정한다.** HTTP 500 이어도 fatal 이 쓰기 **뒤**에 나면 이미 다 기록된 것이다. 판정은 `wp option get` / `wp theme mod get` / `wp post meta get` 로.
  (사례: 같은 라운드 `update_solace_font_and_color` 가 500 을 반환했지만 `set_theme_mod()` 11개 + `solace_global_colors` 는 전부 기록돼 있었다. poc.py 가 `status==200` 을 성공조건으로 잡아 정탐을 실패로 셌다.)

### F. 정직한 심각도 & VDP 수용성
- 심각도·권한요건 부풀리지 않기. **관리자 게이트(`manage_options`) 단일사이트 SQLi/XSS는 VDP 부적격**. 미인증/저권한 + 실제 영향이라야 CVE 가치.
- **F-1. 공유 게이트를 발견하면 그 게이트의 *모든* 사용처를 전수조사한다.** "이 nonce/체크가 유일한 관문"이라는 걸 알았으면 `grep`으로 그 토큰을 검증하는 지점을 전부 뽑고, 각각의 enclosing 함수에 권한검사가 있는지 기계적으로 확인한다. 처음 눈에 띈 1~2개가 전부인 경우는 드물다.
  (사례: solace-extra 에서 처음엔 2개로 봤으나 `'ajax-nonce'` 검증 20곳을 전수확인하니 **무권한 상태변경 핸들러가 5개**였다.)
- **F-3. "신규 취약점"은 DB 목록 조회가 아니라 *옛 버전 소스*로 증명한다 (2026-07-25 R46 실패로 규칙화).** Patchstack/WPScan/NVD 에 "그 버전 항목이 없다"는 것은 **신규의 증거가 아니다** — 공개 항목은 대개 **함수명을 밝히지 않기** 때문에, 같은 결함의 옛 CVE 가 목록에 있어도 "버전이 낮고 무관하다"고 오판하게 된다. **패키징 전 필수 절차:**
  1. 그 플러그인의 **과거 CVE 목록에서 같은 CWE/같은 접근권한**인 항목을 고른다. **CVSS 벡터가 내 판정과 동일하면 강한 경보**로 취급한다.
  2. `api.wordpress.org/plugins/info/1.0/<slug>.json` 의 `versions` 로 받을 수 있는 버전을 확인하고, **그 CVE 의 취약 버전을 실제로 내려받아 내가 지목한 함수를 읽는다.**
  3. 그때도 결함이 있었다면 내 건은 신규가 아니라 **불완전 패치/재도입**이다 → 반드시 **그 CVE 를 인용해 "incomplete fix" 로 제출**한다(독립 발견처럼 내면 중복 처리되고 벤더도 링크를 못 받는다).
  4. 반대로 그 함수가 **그 시점 이후 추가**됐거나 패치가 **다른 파일만** 건드렸다면 신규다 — 이것도 diff 로 증명해서 리포트에 적는다.
  **⭐ F-3-R. 조사 결과는 결론이 무엇이든 사용자에게 보고한다 (사용자 지시 2026-07-25).** `duplicate` 가 나왔다고 **조용히 닫고 넘어가지 말 것.** 확정 취약점이 나오면 (a) 무엇을 확정했는지, (b) CVE 조사에서 무엇이 나왔는지(충돌 CVE·발행일·취약버전), (c) 그래서 결론이 new / incomplete_fix / duplicate 중 무엇이고 왜인지를 **전부 보고**한다. 중복 판정은 실패가 아니라 **조사 결과**이고, 사용자는 그 판단 근거를 볼 권리가 있다(특히 "우리가 제출해서 발행된 CVE"인지 "남이 먼저 찾은 것"인지는 사용자만 아는 정보다). 라운드 요약에도 확정건별로 이 세 줄을 남긴다.
  **이 절차는 `engine6`(`scripts/cve_check.py`)로 기계화돼 있고 `coverage_reconcile.py` 게이트가 강제한다** — 확정건에 결론이 없으면 라운드가 `FAIL (CVE-DD-MISSING=n)` 로 안 닫힌다. 사용: `--audit`(전수 상태) → `--finding <id>`(충돌 후보) → `--fetch <slug> <ver>`(취약버전 소스) → `--resolve <id> --verdict ... --evidence "..."`.

  **⭐ F-3-Q. 기본은 빠른 모드(검색만), 전체 F-3 는 필요할 때만 (사용자 지시 2026-07-25).** 위 4단계 전체(옛 버전 다운로드 + 패치 diff)는 건당 시간이 많이 든다. **따로 지시가 없으면 `--quick` / `--quick-all` 을 쓴다:**
  - **하는 일:** NVD 를 슬러그+표시이름으로 조회 → 충돌 후보 대조(같은 CWE / 동일 CVSS 벡터 / 같은 권한요건). **소스는 안 읽는다.**
  - **같은 CWE 로 걸리면 → `중복 의심`.** 기계가 닫지 않고 **사람에게 올린다**(자동 기록 안 함). 제출 전 사람이 비교한다.
  - **안 걸리면 → `probably_new` 로 기록**(`depth: "search"`). 라운드 게이트는 이걸로 통과한다.
  - **`new`(단정)는 빠른 모드로 낼 수 없다** — `record()` 가 `depth="source"` 를 강제한다. 즉 **"신규 확정"은 옛 버전 소스를 읽었을 때만** 쓴다.
  - **`probably_new` 의 뜻을 오해하지 말 것:** "신규임이 증명됐다"가 아니라 **"이 검색으로는 충돌이 안 걸렸다"** 이다. 공개 어드바이저리는 취약 함수명을 거의 안 적으므로 **무히트는 약한 부정**일 뿐이다. KB 의 `depth` 필드가 이 신뢰도 차이를 기록하며(협업자가 오해하지 않게), **실제 제출 직전에는 사람이 최종 확인**한다.
  - **⛔ F-3-D. NVD-only 는 중복검사로 불충분 — 제출 전 venue DB 4곳을 직접 확인한다 (2026-08-24 실패로 규칙화).** `--quick` 은 **NVD 만** 조회한다. 그런데 `builderius` unauth-SSRF 는 이미 **Patchstack DB** 에 있던 중복이었는데 NVD 엔 없어서(최근 리포트는 CVE 발급 전) `probably_new` 로 통과했고, 제출 후 duplicate 리젝을 먹었다. ⇒ **패키징/제출 직전에 slug+타입으로 아래 4곳을 전부 검색**한다(하나라도 걸리면 duplicate → 제출 안 함). `venue.py` 헤더가 이 4개 URL 을 자동으로 찍는다:
    - Patchstack DB `https://patchstack.com/database/search?type=all&search=<slug>`
    - Wordfence `https://www.wordfence.com/threat-intel/vulnerabilities/search?query=<slug>`
    - WPScan `https://wpscan.com/plugin/<slug>/`
    - NVD `python scripts/cve_check.py --quick <id>` (+ 웹 검색)
    같은 slug 에 **다른 줄**(엔드포인트/함수 다름)이면 중복 아님(F-3 로 내려가 확인) — 하지만 판단 근거를 F-3-R 로 보고한다.
  - **전체 F-3 로 올려야 하는 경우:** ① 같은 CWE 충돌 후보가 있을 때(=`중복 의심`), ② 제출을 실제로 진행하기로 했을 때, ③ 사용자가 요구할 때. R49 `real3d-flipbook-lite` 가 ①의 예다 — 빠른 모드는 `중복 의심`으로 올렸고, 전체 F-3(4.19.1→4.19.2 diff)로 내려가서야 그 CVE 가 **다른 줄**(Settings 서브메뉴 capability)이었음이 드러났다.
  (R46 실증: `yith-woocommerce-product-add-ons` 4.32.0 미인증 `sortable_blocks` 는 **CVE-2023-46635 의 불완전 패치**였다 — 4.2.0 에선 네 핸들러 전부 게이트가 없었고, 4.2.1 이 nonce 를 넣으면서 `enable_disable_*` 엔 admin nonce(`wapo_action`), `sortable_*` 엔 **공개 프론트 nonce**(`addons-nonce`)를 골라 미인증 경로가 남았다. 반대로 같은 라운드 `gdpr-compliant-recaptcha-for-all-forms` 는 공개된 CSRF ≤4.1.1 패치가 `class-settings-menu.php` 만 건드렸고 `delete_message` 는 4.1.1→5.0 이 동일 → **신규 확정**.) **패치 버전이 wordpress.org 에서 내려간 경우(YITH 4.2.1)엔 "취약버전 vs 현재버전" 비교로 대체**할 수 있다.
- **F-2. 제출 단위 = 결함 단위이지 엔드포인트 단위가 아니다.** 여러 엔드포인트가 **같은 인에이블러 + 같은 결함 패턴 + 같은 패치**를 공유하면 **리포트 1건**으로 묶는다(쪼개면 중복 처리). 대신 본문에 엔드포인트 인벤토리를 넣어 벤더가 각 지점을 고치게 한다. 반대로 인에이블러가 다르면(예: nonce 자체가 없는 핸들러, 미인증 + `post_status` 미검사) **별개 결함이므로 분리**한다. poc 폴더도 이 단위를 따른다([[POC_FORMAT.md]] "취약점당 1폴더" = 결함당 1폴더).

### G. 반복 오탐 클래스 선(先) 소거 (메모리 [[scan-recurring-fp-classes]])
벤더 SDK(freemius/CMB2/Redux) · 하드코딩 호스트 SSRF · by-ref 정제/화이트리스트/prepare/absint · 파일레벨 가드 · self-scoped nopriv(호출자 본인만) · 죽은 등록/코드. **이 클래스들은 3단계 `precision.py`가 자동 억제하지만, 2단계 수동 리뷰에서도 먼저 배제한다.**

**⚠ WP magic quotes = 따옴표 기반 SQLi의 도달성 킬러 (2026-07-25, engine3 동적 반증 2회: MPG 라우팅 + newsletter-subscription-form).** WordPress 는 매 요청 `wp_magic_quotes()` 로 `$_GET/$_POST/$_COOKIE/$_REQUEST` **그리고 `$_SERVER` 전체**에 **자동 슬래시**를 붙인다(코드가 `wp_unslash()` 하기 전까지). 그래서 **raw `$_GET[x]` 를 `... LIKE '$x'` / `= '$x'` 같은 따옴표 문맥의 unprepared 쿼리에 넣어도, `'` 가 이미 `\'` 로 escape 돼 문자열을 못 빠져나간다 → 표준 WP 에선 SQLi 아님.** semgrep 의 `rt-wp-sqli-wpdb` 와 taint 엔진은 이 슬래싱을 모델링하지 않으므로 **raw-$_GET→쿼리 히트를 finding 으로 올리기 전 반드시 확인**하라: (1) sink 문맥이 **따옴표 안**인가(따옴표 안이면 magic-quotes 로 대개 방어됨), (2) 코드가 값에 `wp_unslash`/`stripslashes` 를 걸어 **원래 따옴표를 되살리는가**(그러면 진짜 SQLi), (3) **숫자/식별자 문맥**(`= $id`, `ORDER BY $col`, `LIMIT $n` — 따옴표 없음)인가(그러면 magic-quotes 무관, 진짜 후보), (4) 소스가 **정말로 슬래싱 안 되는 곳**인가 — `php://input`(raw 바디)·파일 내용·DB 값·`getallheaders()` 반환값. 이 넷 중 하나면 실제 SQLi 후보, 아니면(=따옴표 문맥+unslash 없음+GET/POST 소스) **FP**. 확실치 않으면 **동적으로 SLEEP/UNION 을 실제 HTTP 로 쏴 확인**(응답 로그에 `\'` 가 보이면 슬래싱에 막힌 것). 코드가 "취약하게 보이는 sink" 여도 **도달성/악용가능성을 동적으로 증명하기 전엔 confirmed 라고 단정하지 말 것**(정적만으로 "확정" 표현 금지).
  - **⛔ `$_SERVER['HTTP_*']`(요청 헤더)는 슬래싱 안 되는 곳이 *아니다* — `wp_magic_quotes()` 가 `$_SERVER` 배열 전체를 슬래시한다 (2026-08-06 engine3 동적 반증, smart-grid-gallery).** 예전에 이 목록이 `$_SERVER`/헤더를 "슬래싱 안 되는 소스"로 잘못 적어 뒀다가 실제로 하마터면 헤더 SQLi 오탐을 낼 뻔했다. `HTTP_CLIENT_IP`/`HTTP_X_FORWARDED_FOR` 을 raw 로 따옴표 문맥 unprepared INSERT 에 넣는 코드를 보고 미인증 SQLi 로 판단했는데, **실측하니 `'` 가 `\'` 로 이스케이프돼 문자열로 저장**됐다(직접 `$wpdb->query` 로는 SLEEP 이 터지지만 HTTP 요청으로는 안 터짐 = 매직쿼트가 헤더도 막았다는 증거). ⇒ **헤더 값이라고 SQLi 후보로 올리지 말 것.** 코드가 그 값에 `wp_unslash()`/`stripslashes()` 를 명시적으로 걸어 따옴표를 되살린 경우에만 진짜 후보다. (진짜로 안 슬래시되는 소스는 `php://input`·파일·DB·`getallheaders()` 다.)

**⚠ G-1. `isset($_POST['...nonce'])` 는 nonce 검사가 아니다 (2026-07-25 R46, 확정 취약점 1건).** 핸들러가 nonce
파라미터를 **요구**하면 engine4 의 "가드 누락" 탐지에는 **가드가 있는 것처럼** 보인다 — 실제로는 그 값을
`wp_verify_nonce()`/`check_ajax_referer()` 에 **한 번도 넘기지 않는** 경우가 있다. 그래서 이 부류는 자동으로
안 잡히고 **오직 수동 정독으로만** 드러난다. 규칙: **nonce 이름이 보이면 그 변수를 `grep` 해서 검증 함수에
실제로 들어가는지 확인하라.** (사례: `gdpr-compliant-recaptcha-for-all-forms 5.0` `delete_message()` 는
`isset($_POST['search_nonce'])` 만 확인하고 검증은 안 하며 `current_user_can()` 도 없다 → 구독자가 저장된 폼
제출 기록 전량 삭제. 같은 파일의 형제 핸들러 5개는 전부 정상적으로 검증하고 있었다 — **F-1 전수조사가 "어디만
빠졌는지"를 드러낸다.**)

**⚠ G-2. 미인증(`nopriv`) 진입점을 지키는 nonce 가 *프론트엔드*에서 발급되면 그건 인가가 아니다 (2026-07-25 R46,
확정 취약점 1건).** 메모리의 "관리자 nonce 가 모든 admin 페이지에 찍히면 역전된다" 규칙의 **쌍둥이 형태**다:
관리자용 동작을 `wp_ajax_nopriv_` 로 등록해놓고 `check_ajax_referer('<프론트 nonce>')` 만 걸면, 그 토큰은
`wp_localize_script` 로 **모든 방문자에게 배포**되므로 로그아웃 공격자가 그냥 페이지에서 긁어온다. **판정 절차:
nonce action 문자열을 `grep` → `wp_create_nonce` 발급 지점이 프론트 스크립트(`wp_enqueue_scripts`)면 = 게이트
없음.** (사례: `yith-woocommerce-product-add-ons 4.32.0` `sortable_blocks`/`sortable_addons` 는
`class-yith-wapo-front.php:144` 의 공개 `addons-nonce` 만 보고 `current_user_can()` 이 없어 미인증 쓰기 가능.
같은 파일의 `enable_disable_*` 는 관리자 화면에서만 발급되는 `wapo_action` nonce 를 써서 도달 불가 — **같은
플러그인 안에서도 nonce 출처에 따라 결론이 갈린다.**)

**⚠ G-2a. `data-*` 속성으로 찍힌 nonce도 같은 부류다 — 오히려 더 나쁘다 (2026-07-26 R52, 확정 2건).** G-2 는
`wp_localize_script` 를 예로 들지만, R52 의 확정 2건은 **둘 다** 같은 구조였다: `wp_ajax_nopriv_` 핸들러 +
`wp_verify_nonce()` 단독 가드 + **그 nonce 를 플러그인이 스스로 공개 HTML 에 출력**. 로그아웃 사용자의 nonce 는
user ID 0 + 빈 세션 토큰에만 묶이므로 **한 방문자가 긁은 토큰이 다른 모든 익명 호출자에게 유효하다.**
- `responsive-addons-for-elementor 2.2.2` — Load More 버튼에 `data-nonce` 를 `data-page-id`·`data-widget-id`·
  `data-template`·`data-args` 와 **함께** 출력한다. 요청 전체가 조립된 채 공개돼 있어 `data-args` 만 바꾸면 된다.
- `wp-ecommerce-paypal 2.0.5` — `wp_enqueue_scripts` 에서 **모든 프론트 페이지**에 localize.
**판정 절차 보강: nonce action 을 grep 할 때 `wp_create_nonce` 뿐 아니라 `data-nonce`·`add_render_attribute`·
`wp_json_encode(... nonce ...)` 도 같이 본다.** 위젯/버튼 렌더러에 박힌 nonce 는 프론트 nonce 와 동급이다.

**⚠ G-2b. 클라이언트가 준 쿼리/금액을 그대로 신뢰하는 부류는 taint 엔진이 절대 못 잡는다 (2026-07-26 R52).**
sink 이 "위험 함수"가 아니라 **`new WP_Query($args)` / 결제 금액 필드**라서 sink 목록에 없다. R52 확정 2건 모두
engine0/1b/2/4 가 **한 건도 후보로 올리지 않았고** 수동 정독으로만 나왔다. 정독 시 체크:
- `parse_str($_POST[...], $args)` → `new WP_Query($args)` : 키 화이트리스트/`post_status` 고정이 없으면
  **미인증 비공개글(private·draft·pending) 노출**. `WP_Query` 는 `perm` 인자가 있을 때만 작성자 제한을 건다.
- 결제/주문 핸들러가 **금액·수량·상품ID 를 요청에서 읽는가** → 저장된 권위 값(post meta/옵션)과 대조하는가.
  대조 코드도 IPN/웹훅도 없으면 결제 금액 조작이다.

**⚠ G-2b. 핸들러 몸통이 "아무것도 안 하는" 미인증 진입점이 가장 위험할 수 있다 — 디스패처 (2026-07-28,
확정 1건).** G-2 는 *가드*의 함정이고 이건 *영향*의 함정이다. `contact-form-7-dynamic-text-extension 5.0.6`
의 `wp_ajax_nopriv_wpcf7dtx` 핸들러는 옵션도 메타도 안 건드린다 — 그래서 engine4 의 `_analyze_handler()`
가 "민감 동작 없음"으로 **건너뛰었고**, triage 표면점수가 **0.0** 이라 T3 로 떨어졌다. 실제로는 요청 값을
`do_shortcode('[' . $value . ']')` 로 넘긴다 → **그 핸들러의 영향 범위는 자기 몸통이 아니라 그 사이트에
등록된 다른 모든 것**이다(실측: 미인증으로 `[CF7_bloginfo show=admin_email]` = 관리자 메일, Code Snippets
설치 사이트에선 저장된 스니펫 소스 + uid=0 실행).
- **규칙: 미인증 진입점을 볼 때 read/write sink 가 없다고 닫지 말고 "런타임에 결정되는 호출"을 찾아라** —
  `do_shortcode($x)` · `call_user_func($x)` · `apply_filters($x, …)` · `do_action($x)` · `$$f()`.
  리터럴 태그(`do_shortcode('[banner]')`)는 해당 없음.
- **툴킷 반영**: `authz.py` 에 `SENSITIVE_DISPATCH` 추가 + `_analyze_handler()` 가 **호출 1홉**을 따라간다
  (DTX 는 핸들러가 헬퍼만 부르고 `do_shortcode` 는 그 헬퍼 안에 있었다). 회귀는
  `scripts/tests/test_authz.py` — 합성 픽스처라 플러그인이 디스크에 없어도 **항상 돈다**.
- **덤으로 잡은 조용한 버그**: `NONCE_ACTION_RE` 의 첫 인자 매칭이 `[^,]+` 라
  `wp_verify_nonce(helper('n', $_POST), 'action')` 처럼 **첫 인자가 함수 호출**이면 안쪽 콤마에서 끊겨
  action 문자열을 못 뽑았다 → **공개 nonce 인데 "출처 불명"으로 강등**(high→medium). 고쳤다.
- **`guard_sweep` 은 여전히 nonce 를 가드로 센다** — 이 건도 `guarded: 2 / NO-GUARD 0` 으로 나왔다.
  스윕의 "guarded" 는 **가드 존재**이지 **인가**가 아니다. nopriv 진입점은 스윕 결과와 무관하게 G-2 절차
  (nonce action 발급 지점 grep)를 손으로 밟아라.

**⚠ G-2c. 등록 컨텍스트 확인 — `admin_init` 은 admin-ajax 에서 발화한다 (2026-07-28 실측).**
`wp_ajax_*` 핸들러가 `admin_init` 안에서 등록되면 admin-ajax 에서도 도달한다. 반대로 `is_admin() && !DOING_AJAX` 로 감싼 초기화는 진짜로 제외된다.
- **프로브 규칙:** `$wp_filter` 확인은 `shutdown` 훅에서(wp_loaded 는 admin_init 전이라 안 보임). 모든 로그 줄에 요청 ID 를 붙인다(요청 혼선 방지).
  ```php
  if (!defined('RT_REQ_ID')) define('RT_REQ_ID', substr(md5(uniqid('',true)),0,6));
  add_action('shutdown', function () { global $wp_filter; $a = 'wp_ajax_<action>';
    file_put_contents('/tmp/p.log', sprintf("req=%s ctx=%s logged_in=%s registered=%s\n",
      RT_REQ_ID, (defined('DOING_AJAX')&&DOING_AJAX)?'AJAX':(is_admin()?'ADMIN':'FRONT'),
      is_user_logged_in()?'yes':'no', isset($wp_filter[$a])?'YES':'NO'), FILE_APPEND);
  }, PHP_INT_MAX);
  ```
- **"도달 불가"는 확정만큼 강한 주장이다 — 같은 수준으로 증명하라.** 검증 후 mu-plugin 과 로그는 반드시 삭제.

**⚠ G-2d. `admin_init` 은 `admin-post.php`·`admin-ajax.php` 에서 *미인증* 으로도 발화한다 → 등록 메뉴가 `manage_options`
여도 핸들러가 미인증 도달일 수 있다 (2026-08-31 실측 확정, wpupper-share-buttons).** G-2c 의 확장이자 반전이다.
`add_submenu_page(..., 'manage_options', '<slug>', <cb>)` 로 등록된 관리자 페이지의 로직을 **`admin_init` 훅**에서 돌리고
그 훅을 `$_GET['page']==='<slug>'` 같은 **요청 파라미터로만** 게이트하면(capability 검사 없이), 이건 관리자 전용이 아니다.
- 이유: `wp-admin/admin.php`(모든 admin 파일이 최상단에서 require)는 `page` 파라미터가 있으면 **`admin_init` *전에*** 그
  페이지의 등록 capability 를 검사해 미달이면 `wp_die`(302/403) 한다. 그래서 `/wp-admin/admin.php?page=<slug>` 나
  코어 페이지(`profile.php?page=<slug>` 등, 이들도 admin.php 를 require)로는 저권한자가 `admin_init` 에 **도달하지 못한다** —
  "가드가 있는 것처럼" 보인다.
- **그런데 `admin-post.php` 와 `admin-ajax.php` 는 그 per-page capability 라우팅을 하지 않고, nopriv 를 지원하므로
  `admin_init` 을 `user=0`(미인증) 에게도 발화시킨다.** ⇒ `/wp-admin/admin-post.php?page=<slug>&<핸들러 파라미터>` 로
  치면 미인증 요청이 `admin_init` 에 도달하고, 그 핸들러가 capability 를 스스로 확인하지 않으면 그대로 실행된다.
  (⚠ `admin-ajax.php` 는 WP7 에서 `action` 파라미터가 없으면 `wp_die('0',400)` 하므로 **더미 `&action=x`** 를 붙인다 — 랩 함정 목록의 WP7 항목과 동일.)
- **판정 절차:** `admin_init`(또는 `admin_menu` 밖에서 도는 초기화) 에 걸린 핸들러를 보면, 게이트가 **capability 냐 요청 파라미터냐**를
  가른다. `is_sharing_report_page()` 처럼 `$_GET['page']` 만 비교하는 헬퍼는 **가드가 아니다.** 등록 메뉴의 `manage_options` 는
  그 훅을 지키지 않는다(메뉴 렌더만 지킨다). 실측은 세 진입점을 대조한다: `admin.php?page=`(→302/403, 코어 게이트) vs
  `admin-post.php?page=`(→실행) vs 미인증 반복. 프로브 mu-plugin 으로 `admin_init … user=0 login=N 핸들러훅=YES` 를 확인한다.

**⚠ G-3. 엔진 패턴 아티팩트 — sink 처럼 보이는 "글자" (2026-07-26 R52).** 정독 중 아래는 즉시 FP 로 닫는다.
- **배열 키가 `include`** : `$args['include'] = $terms;` 가 include/require sink 으로 잡힘
  (`tag-groups/include/helpers/class.rest_api.php:468`).
- **문자열 리터럴 `'print'`** : `if ('print' !== $_GET['sc_et_action'])` 가 print 출력 sink 으로 잡힘
  (`sugar-calendar-lite .../front-end/print.php:23`).
- **`call_user_func($cb, $tainted)`** : 오염된 건 **인자**이고 콜백은 내부 설정이면 FP. 콜백 자체가 요청에서
  오는지만 본다(대개 `is_callable()`/화이트리스트가 붙어 있다).
- **`file_get_contents('php://input')`** / `$_FILES[...]['tmp_name']` : 리터럴·PHP 관리 경로다.
- **변수 이름이 sink 이름과 같은 경우 (2026-07-26 R53 추가)** : `$include = $exists && $visible;` 가
  include/require 로(`checkoutwc-lite/includes/Adapters/CartItemFactory.php:26`), `$echo` 라는 지역변수가
  echo XSS 로(`squirrly-seo/controllers/Api.php:127`) 잡힌다. R52 의 `$args['include']` 와 같은 부류다.

**⚠ G-5. `admin_enqueue_scripts` + `$_GET['page']` 분기의 nonce 는 유출 벡터가 아니다 (2026-07-26 동적 반증).**
`admin.php` 가 `$_GET['page']` 를 `$_registered_pages` 에서 찾아 **등록된 capability 를 검사한 뒤에만** `admin_enqueue_scripts` 를 발화한다. 저권한자가 `?page=<슬러그>` 를 붙여도 권한 미달이면 403 `wp_die`.
- **판정:** `add_submenu_page`/`add_menu_page` 의 capability 인자를 확인. `manage_options` 면 도달 불가. `read` 같은 저권한이면 진짜 후보.
- **역전 규칙이 적용되는 건 다른 경우:** screen 검사 없이 **전 admin 페이지**에 localize/echo 하거나 `wp_enqueue_scripts`(프론트)에서 뿌리는 경우만.

**⚠ G-4. 가드 스윕(F-1 자동화)은 그 플러그인의 "커스텀 가드 래퍼"를 먼저 찾고 나서 돌려라 (2026-07-26 R53).**
R51(vikbooking)에 이어 **두 번째로 같은 실수**를 했다. `link-whisper` 의 79개 AJAX 핸들러를 정규식으로 훑어
"capability 도 nonce 도 없는 핸들러 10건"(그 중 `wpil_wizard_save_oai_key` — OpenAI API 키 저장)을 뽑았는데,
**전부 오탐**이었다. 이유: 그 플러그인은 `check_ajax_referer` 가 아니라 자체 래퍼
`Wpil_Base::verify_nonce($key)` 를 쓰고, 그 래퍼는 nonce 를 `$user->ID . $key` 에 묶는다. 내 정규식이 그걸
몰랐다. **절차: 스윕 전에 `grep -n "function .*\(nonce\|permission\|verify\|check\)" ` 로 플러그인 자체 가드
헬퍼를 먼저 찾아 패턴에 넣는다.** 그리고 스윕 결과는 **가설**이므로 보고 전에 반드시 (a) 핸들러 본문을 읽고
(b) 동적으로 찔러본다. 스윕 숫자를 그대로 리포트에 쓰지 말 것.

**⚠ G-6. 가드가 "호출되었다"와 "검증했다"는 다르다 — fail-open 게이트 (2026-07-27, 확정 1건).**
G-4 의 다음 단계다. G-4 는 "커스텀 래퍼를 가드로 인정하라"였는데, **그 래퍼가 입력이 비면 통과시키는
경우**가 있다. 이러면 engine4·`guard_sweep.py`·수동 grep 이 **전부** "가드 있음"으로 읽는다 —
호출 사실만 보이고 반환 경로는 안 보이기 때문이다. G-1(`isset($_POST['nonce'])` 는 검사가 아니다)의
쌍둥이이며, **가드를 안 쓰는 플러그인보다 오히려 더 잘 숨는다.**
- 사례: `woo-rede 5.4.4` `validate_webhook_security()` 는 `$tid === ''` 면 `return true` 한다.
  호출자 둘 중 `handle3dsSuccess` 는 `tid` 를 먼저 필수 확인해 이 분기에 못 가지만,
  `handle3dsFailure` 는 `reference` 만 확인한다 → **파라미터를 빼면 검증이 통째로 건너뛰어진다.**
  표면점수 2.5(T2), `engine4 authz=0` 이었고 **F-1 전수조사로만** 드러났다.
- **판정 절차: 가드 래퍼를 찾았으면 거기서 멈추지 말고 함수 본문을 열어 `return true`/`return;` 로 가는
  경로를 전부 센다.** 특히 `if (empty($x)) return true;` / `if (!isset($x)) return true;` 형태.
  그리고 호출자마다 **그 입력을 필수로 요구하는지**를 따로 확인한다(호출자 비대칭이 핵심).
- **동적 확인법이 매우 강력하다 — "파라미터를 빼면 통과, 넣으면 403"** 이면 확정이다.
  PoC 에 이 대조군을 반드시 넣는다(리뷰어에게 결함을 한 줄로 증명한다).
- **⭐ G-6a. 빈 문자열끼리 비교하는 fail-open 도 같은 부류다 (2026-07-28, 확정 2건).**
  `if ($key != get_option('x_api_key')) { 거절; }` — 옵션이 **설정된 적 없으면** `''` 이고 헤더가 없으면
  `$key` 도 `''` 이라 `'' != ''` 가 거짓 ⇒ **아무 값도 안 보내는 요청이 인증을 통과**한다.
  (`hungarian-pickup-points-for-woocommerce 4.2.5` 의 Kvikk IPN + REST 두 곳. 그 사이트가 Kvikk 를 안 쓰면
  옵션이 없으므로 **정상 설치의 기본 상태**가 곧 취약 상태다 — §E-1 의 "비지원 구성" 함정이 아니다.)
  판정 절차: 가드가 `get_option()` 과 비교하면 **그 옵션이 비어 있을 때 무슨 일이 나는지**를 먼저 묻는다.
  `hash_equals()` 를 쓰더라도 **빈 기대값을 먼저 거절**하지 않으면 같은 구멍이다.
  대조군은 G-6 그대로: **헤더를 빼면 200, 아무 값이나 넣으면 401** 이면 확정.

**⚠ G-7. `class_exists()` 에 사용자 입력을 넣는 것은 LFI 프리미티브가 **아니다** (2026-07-28, 실측 기각).**
`meow-gallery` 에서 `$layoutClass = 'Meow_MGL_Builders_' . ucfirst($atts['layout']); class_exists($layoutClass);`
를 보고, 그 플러그인의 오토로더가 클래스명을 `strtolower()` 해서 `require(MGL_PATH.'/classes/builders/'.$name.'.php')`
로 바꾸는 것을 확인했다 → "미인증 LFI" 로 보였고, `esc_attr()` 는 `/` 와 `.` 을 안 막으니 traversal 도 살아 있었다.
**그런데 안 된다.** PHP 는 클래스명이 **유효 식별자일 때만** 오토로더를 호출한다. 랩에서 문자별 실측:

| 클래스명 | 오토로더 호출 |
|---|---|
| `Rt_Probe_Plain` | **YES** |
| `Rt_Probe_With.Dot` / `-Dash` / `/Slash` / `` Space`` | **NO** |
| `Rt_Probe_With\Backslash` | YES (네임스페이스 구분자) |

⇒ 경로 구분자가 들어가는 순간 `class_exists()` 는 오토로더를 **부르지 않고** false 를 돌려주므로 `require()` 에
도달할 수 없다. **이 형태를 보면 여기서 멈추고 다른 걸 보라.** (반대로 `\` 만 쓰는 PSR-4 오토로더에서
`A\B` 를 디렉터리로 바꾸는 구현이라면 그때는 다시 봐야 한다.)

**⚠ G-8. `add_query_arg(array(...), '')` 는 `REQUEST_URI` 로 폴백하지 않는다 (2026-07-28, 실측).**
코어는 **2번째 인자가 없거나 `=== false`** 일 때만 `$_SERVER['REQUEST_URI']` 를 쓴다. `''` 는 strict 비교라
둘 다 아니어서 결과가 **상수 문자열**이 된다. dataflow 엔진은 이 분기를 모델링하지 못해
`echo "... href=\"{$url}\""` 를 반영 XSS 후보로 올린다(`bookingcom-official-searchbox` 사례).
⇒ 이 형태를 보면 `wp eval-file` 로 1줄 확인하고 닫는다.

**⚠ G-9. `esc_attr()` 는 `]` 를 막지 않는다 — 숏코드 문자열 연결은 임의 숏코드 실행이다 (2026-07-28, 확정 1건).**
`do_shortcode('[foo id="' . esc_attr($user) . '"]')` 에서 `esc_attr` 은 `"`·`'`·`<`·`>`·`&` 만 인코딩한다.
`$user = '1] [bar attr=x'` 면 첫 `]` 가 `[foo]` 를 닫고 뒤가 **새 숏코드로 파싱**된다.
실측 확인 사항 둘: (a) **따옴표 있는 속성은 `esc_attr` 때문에 안 먹지만 따옴표 없는 속성은 그대로 먹는다**
— 사실상 모든 숏코드에 인자를 넘길 수 있다. (b) 한 요청에 **여러 숏코드**를 넣을 수 있다.
임팩트 표기 주의: 코어만 있는 사이트의 상한(`[gallery]`/`[playlist]` 렌더)과 "설치된 플러그인 숏코드에 따라
달라지는 부분"을 **분리해서** 쓴다. `[embed]` 는 순수 `do_shortcode` 경로에서 `__return_false` 라 oEmbed SSRF 가
**아니다**(실측) — 여기서 SSRF 를 주장하면 과장이다.

**⭐ G-4 자동화: `scripts/guard_sweep.py`** — 커스텀 래퍼를 3홉까지 따라가는 transitive 스윕.
```bash
python scripts/guard_sweep.py platforms/wordpress/plugins/<slug>          # 전체 진입점
python scripts/guard_sweep.py platforms/wordpress/plugins/<slug> --unauth-only
```
- `wp_die` 는 가드 토큰이 아니다(표준 종료 함수 — 가드로 세면 조용한 미탐). 출력은 **가설** — G-4 원칙(본문 정독 + 동적 프로브) 적용.
- **알려진 사각:** (a) minified 1줄 PHP → `HANDLER-NOT-FOUND`(파서 미스이지 발견 아님), (b) 진입점 열거 범위가 ajax/REST/admin-post 뿐 — `init` 훅·숏코드는 손으로 교차확인(규칙 0-b), (c) 정적 콜백 `['Class','method']` 에서 첫 원소를 잡으면 전부 NOT-FOUND.
- 옛 버전에 돌려 가드 수 변화를 보면 **불완전 패치(engine5 n-day) 증명**에도 쓸 수 있다.

**⛔ G-10. 파일을 읽어도 그 내용이 *공격자에게* 돌아오지 않으면 "arbitrary file read" 가 아니다 (2026-08-31, 제출 후 리젝).**
`wp-layouts 0.6.22` 의 `AGSLayoutsUploader::run()`([uploader.php:113](platforms/wordpress/plugins/wp-layouts/includes/uploader.php:113))은
구독자가 traversal 로 `file_get_contents('.../wp-config.php')` 를 **실행하게** 만든다 — 여기까지만 보고 "구독자 임의 파일읽기(C:H, 6.5)"
로 확정·제출했다가 기각됐다. **그런데 읽은 내용은 공격자 응답에 절대 안 담긴다:** `base64_encode` 되어
`$apiData['response[data]']` 로 들어가 **벤더 서버(`ls.wplayouts.space`)에 `wp_remote_post` 로 나갈 뿐**([uploader.php:116·126](platforms/wordpress/plugins/wp-layouts/includes/uploader.php:116)),
AJAX 회신([uploader.php:137-172](platforms/wordpress/plugins/wp-layouts/includes/uploader.php:137))은 벤더의 job-state/status/progress 만 돌려준다.
게다가 **아웃바운드 자체가 토큰 게이트 뒤**라([api.php:42-53](platforms/wordpress/plugins/wp-layouts/includes/api.php:42), 없으면 `AGSLayoutsApiTokenException` → `{"error":"auth"}`),
그 토큰은 **구독자가 설정할 수 없다**(설정/로그인 페이지가 `edit_posts` 요구 = Contributor+, [ags-layouts.php:212](platforms/wordpress/plugins/wp-layouts/ags-layouts.php:212)),
있더라도 데이터는 **사이트 소유자의 벤더 계정** 아래로 업로드된다. → 공격자는 파일을 **회수할 수 없다**.
**이건 §H-7b(SSRF: "본문이 호출자에게 돌아오느냐")의 파일읽기 버전이다.** file-read/LFI/download 를 확정하기 전에 **§I 처럼 read 지점을
공격자까지 추적**하고 아래를 물어라:
1. **읽은 내용이 어디로 가나?** ⓐ **HTTP 응답으로 공격자에게** 돌아오나(→ 진짜 file read), ⓑ **제3자 sink**(벤더 API·이메일·외부저장·로그)로 나가나(→ 공격자 미회수 = file read 아님), ⓒ **DB/옵션/메타에 저장만** 되나(→ 그걸 **다시 공격자 권한으로 읽는** 경로가 따로 있어야 회수 성립).
2. **회수 경로에 게이트가 있나?** 토큰·계정·상위 권한이 필요하면 **주장한 권한(구독자)이 그 게이트를 스스로 넘는지** 확인. 못 넘으면 그 권한으로는 미회수다.
3. ⓑ/ⓒ 로 판명되면 **`C:H` 를 쓰지 말 것** — 남는 것은 대개 **CWE-862 미인가 + 제3자 데이터 egress**(저임팩트, WPScan 행)이지 기밀성 임팩트가 아니다. (리포트 Limits 절에 "회수하려면 토큰+벤더계정 필요" 라고 *스스로 적었다면* 그건 곧 리젝 사유다 — 그 문장이 보이면 확정을 멈춰라.)
> ℹ️ **살릴 여지:** `getToken()` 이 per-user 라 **Contributor+**(=`edit_posts`)면 설정페이지에서 *자기* 벤더 계정으로 로그인 →
> 파일이 **본인 계정**으로 업로드되어 회수 가능 = 진짜 file read. 단 그건 구독자가 아니라 **Contributor+ · 공격자 벤더계정 보유 · 벤더 플랫폼에서 회수** 라는 **다른(좁은) 리포트**다. 권한을 올려 다시 주장할 거면 그렇게 프레이밍한다.

**⛔ G-11. nonce 가 그 역할에게 발급 안 되면 nonce 가 곧 게이트다 — 저권한 도달을 주장하지 말 것 (2026-09-09, 제출 후 리젝).**
G-2/G-2a 의 **거울상**이다. G-2 는 "nonce 가 *공개/프론트*에 발급되면 인가가 아니다"였는데, 그 역(逆)도 규칙이다:
**핸들러가 `wp_verify_nonce(..., '<action>')` 만으로 지키는데 그 `<action>` nonce 가 주장한 역할에게 발급되는
경로가 없으면, nonce 는 (권한체크가 아님에도) *사실상* 그 역할에 대한 접근장벽으로 작동한다.** nonce 는
`wp_create_nonce()` 실행으로만 나오고 저권한 사용자는 임의 PHP 를 못 돌리므로, 플러그인이 그 nonce 를
**저권한자가 로드할 수 있는 화면에 출력하지 않으면 저권한자는 line 을 통과할 수 없다.**
- 사례: `sunshine-photo-cart 3.7` `sunshine_delete_payment_method`([payment-methods.php:116](platforms/wordpress/plugins/sunshine-photo-cart/includes/admin/options/payment-methods.php:116))
  는 `current_user_can()` 없이 `LIKE '%{$id}'` 에 `sanitize_text_field($_REQUEST['instance_id'])` 를 그대로
  꽂는 **진짜 SQLi sink** 다. "nonce 는 CSRF 토큰이지 권한이 아니다(G-2)"만 보고 **"구독자 SQLi, CVSS 8.8"로
  확정·제출 → 기각**("Step 2 of your PoC is not a valid step"). 이유: `grep -rn "sunshine-delete-payment-method"`
  결과가 **검증부 1곳뿐** — 이 nonce action 을 `wp_create_nonce` 로 **발급하는 코드가 플러그인 어디에도 없다**
  (삭제 버튼·JS 호출조차 없는 사실상 orphan 핸들러). 구독자는 그 nonce 를 얻을 방법이 없어 도달 불가였다.
- **판정 절차(저권한=Subscriber/Contributor/Author 주장 시 필수):** sink 를 지키는 nonce action 을 발견하면
  **그 문자열을 `grep -rn "wp_create_nonce('<action>')\|data-nonce\|add_render_attribute\|wp_json_encode.*nonce"`
  로 발급 지점을 찾는다.** ⓐ **발급 지점이 없다** → 그 역할(그리고 대개 누구도) 도달 불가 → 취약점 아님/제출 금지.
  ⓑ **발급 화면이 `current_user_can(상위권한)` 로 게이트**(예: `admin.php?page=...` 가 `sunshine_manage_options`/
  `manage_options` 요구, §G-5) → 그 상위 권한자만 도달 → 주장 역할을 **그 권한으로 올려** 다시 프레이밍하거나 포기.
  ⓒ **발급 화면이 주장 역할에게 열려 있다**(프론트 `wp_enqueue_scripts`·저권한 admin 페이지·공개 HTML) → 그때만
  저권한 도달이 성립(=G-2 의 원래 시나리오). **셋 중 어디인지 코드로 못 짚으면 저권한 도달을 주장하지 않는다.**
- ⛔ **§I-2 스텁 정직성과 직결:** 동적검증(engine3)에서 `wp_create_nonce('<action>')` 를 **직접 실행해** nonce 를
  만들어 넣으면, 실제 저권한 공격자가 못 하는 동작을 하네스가 대신해 준 것 → **스텁이 진짜보다 관대**해져 없는
  도달성을 "확정"한다. nonce 는 **공격자가 실제 요청으로 받아올 수 있는 경로**에서만 얻어 PoC 에 쓴다.
- **기계 게이트:** `venue.py` 가 강제한다 — 저권한(subscriber/contributor/author/customer) 주장이면 헤더에
  §G-11 필수확인 줄이 **항상** 뜨고, 도달이 nonce 통과에 달렸으면 `--precondition nonce-gated` 로 모든 venue 를
  **CONDITIONAL** 로 떨군다(발급 지점을 코드로 확인한 뒤 `--precondition none` 으로 해제).

---

## H. ⭐ 미인증 고위험 클래스를 함께 사냥한다 (사용자 지시 2026-07-26)

> "인증도 좋은데 **비인가자가 하는 SSRF · XSS · SQLi · RCE · file upload** 같은 중대한 취약점들도
> 찾을 수 있게 이 부분들도 집중해서 봐줘 앞으로."

접근제어(BAC/IDOR)는 계속 본다 — 지금까지 확정건 대부분이 그 부류였고 자동화가 가장 못 보는 영역이다.
**다만 그것만 보고 라운드를 닫지 않는다.** T1/T2 정독에서 위 다섯 클래스를 **미인증 도달성 기준으로** 함께
전수 대조하고, 라운드 리포트에 **"이 다섯 클래스를 어디까지 봤는지"를 명시**한다.

**⭐⭐ H-BAC. BAC 는 두 종류로 나눠 다룬다 — A형 강등, B형 유지 (사용자 지시 2026-08-11).**
사용자: *"BAC 는 거의 VDP 에 해당하지 않으니, 저임팩트 BAC 진단에 쓰던 토큰·시간을 VDP 범위 클래스에 더 쓰게 해줘."*
이건 위 2026-07-26 지시("BAC 계속 본다")를 **폐기하는 게 아니라 정밀화**한 것이다 — 값어치 없는 부분만 잘라낸다.

| | **A형 (강등)** | **B형 (유지·최우선)** |
|---|---|---|
| 정의 | 로그인 게이트 + 저임팩트. nonce/`current_user_can` 누락이지만 **트리거에 로그인 세션 필요**, 민감 sink 미도달 | **미인증/저권한**이 민감 sink 도달: 데이터 노출·옵션 쓰기·이메일 릴레이·계정탈취 |
| VDP 자격 | 거의 없음 (재현 오탐 최다 클래스) | 높음 — **이 프로젝트 제출 성과의 대부분** (advanced-posts-listing 미인증 meta 노출, juiz 미인증 이메일 릴레이) |
| 정독에서 | **깊이 추적하지 않는다.** 그 예산을 VDP 클래스로 돌린다 (SQLi·RCE·POI·SSRF·XSS·upload·권한상승·옵션쓰기) | **끝까지 추적 + 체이닝**(§I) |

- ⛔ **A형은 "안 본다"가 아니라 "우선순위를 낮춘다"다.** engine4(authz)는 **끄지 않는다**. nonce-gated admin BAC 는
  **논스가 매 관리자 페이지에 찍히면 진짜 미인증 결함으로 뒤집힌다**(재발 FP 클래스의 반전) — 그래서 스윕과 후보 생성은
  남기고 **읽기 순위만 내린다.** 정독 슬롯이 남으면 A형도 읽되, VDP 클래스를 먼저 소진한 뒤다.
- ⚠ **경계가 불명(`entry=unknown`)이면 A형으로 취급하지 않는다.** 태거가 로그인 게이트라고 **확실히 판명한 것만**
  강등한다 — 못 잡은 진짜 B형을 실수로 가라앉히지 않기 위해서다. `options_write`/`privilege_escalation` 등
  이름만으로 임팩트가 서는 클래스에 authz 후보가 닿으면 그것도 B형(강등 제외)이다.
- 라운드 리포트의 BAC 줄엔 **A형/B형을 구분해서** 적는다("A형 n건 강등, B형 m건 추적").

### H-confirmed. 클래스별 확정 실적 (2026-08-24 KB 스냅샷, findings 10,382건)

| 클래스 | 확정 | 비고 |
|---|---|---|
| broken_access_control | 150 | 전체의 56% — 자동화가 가장 못 보는 영역, 이 프로젝트 주력 |
| xss (전체) | 26 | stored + reflected + contributor 합산 |
| ssrf | 14 | read-SSRF(본문반환)가 대부분 |
| options_write | 9 | `update_option` 미인증 도달 |
| idor | 9 | 첨부·주문·이벤트 데이터 노출 |
| sqli | 11 | magic quotes 통과 자리(ORDER BY·LIMIT·unslash) |
| lfi / path_traversal | 8 | include + readfile 합산 |
| auth_bypass | 5 | type juggling · fail-open · 2FA 우회 |
| file_upload | 3 | 확장자 완전 제어만 확정 |
| privilege_escalation | 2 | Contributor+ 획득 |
| 기타 (csrf, dos, xxe, poi, csv_inj, payment, shortcode_inj) | 각 1~2 | |
| **합계** | **268** | |

- **BAC 가 절반 이상** — A형(로그인+저임팩트) 강등 후에도 B형이 주력. 정독 예산을 VDP 클래스에 더 써도 BAC B형은 계속 최다.
- **XSS 후보 4,463건 vs 확정 26건**(0.6%) — 잡음 대비 신호가 극히 낮다. `triage.py` 가 per-candidate 0.75 로 낮게 둔 이유.
- 이 표는 `python -c "..."` 로 KB 를 세서 만든다(스크립트 아님 — 필요하면 `scripts/` 아래 `kb_stats.py` 로 도구화).

### H-0. 툴킷에 반영된 것 (2026-07-26)

- **`triage.py` 가중치 재조정** — 고위험 인젝션 sink 를 authz 와 **동급(3.0, 이전 2.0)** 으로 올리고,
  미인증 보너스를 `2.5`(이전 1.5)로 키웠으며, **미인증 ∩ 위 다섯 클래스**면 `+1.5` 를 더 얹는다.
  결과: 미인증 SQLi 후보 하나(7.0)가 인증 필요한 BAC 하나(3.0)보다 위로 올라온다.
  - **⭐ 2026-08-11 추가 (H-BAC 강제):** `entry=authed` 로 확실히 로그인 게이트로 판명된 authz 후보(=A형)는
    `_W_AUTHZ_AUTHREQ=1.0` 으로 강등된다(인젝션 sink 3.0 아래, 잡음 0.5 위 — engine4 는 계속 후보를 낸다).
    **미인증·`entry=unknown`·민감클래스**(options_write/privesc 등, vdp_high +3.0)는 full 3.0 을 유지한다.
    실측: 이제 A형 BAC 하나(1.75)가 인증 SQLi 하나(4.0)·미인증 BAC 하나(6.25) 아래로 내려간다.
    회귀 테스트 `scripts/tests/test_triage.py`(A형/B형 분리 + unknown 보호 케이스 포함).
  XSS 는 per-candidate 0.75 로 **낮게** 둔다 — 모든 플러그인에 echo sink 가 수십 개라 가중치를 높이면
  **신호가 아니라 잡음이 티어를 결정**한다. 미인증 XSS 는 위 두 보너스로 떠오르게 한다.
- **`rules.py` sink 사각지대 보완** — 아래 두 개는 **구조적으로 탐지 자체가 불가능**했다:
  - **curl SSRF**: taint 는 `curl_setopt($ch, CURLOPT_URL, $tainted)` 에서 들어오는데 sink 는
    `curl_exec($ch)` 였다. 그 줄엔 source 도 오염변수도 없으니 `scanner.py` 가 **영원히 못 잡는다**.
    → `curl_setopt(...CURLOPT_URL...)` / `curl_init($var)` 추가. `CURLOPT_POSTFIELDS` 는 SSRF 가
    아니므로 `CURLOPT_URL` 이 같은 줄에 있을 때만 매치하도록 좁혔다.
  - **업로드**: `move_uploaded_file`·`wp_handle_upload` 둘뿐이라 WP 플러그인이 실제로 쓰는 미디어
    헬퍼 경로를 전부 놓쳤다 → `wp_handle_sideload`·`media_handle_upload`·`media_handle_sideload`·
    `wp_upload_bits`·`wp_insert_attachment`·`download_url` 추가.
  - RCE 에 `extract(` 추가(=`extract($_POST)` 로 지역변수·가드 변수 덮어쓰기).

### H-1. SSRF — WP 에서의 판정 기준은 딱 하나: **safe 변형을 썼는가**

> ✅ **2026-08-05: engine 7 에 `ssrf` 축이 생겼다.** 아래 기준을 그대로 인코딩한다 —
> 안전 변형(`wp_safe_remote_*`/`wp_http_validate_url`)이면 제외, **목적지**가 요청 것일 때만 후보
> (본문만 제어되는 `wp-google-map-plugin` 모양은 CWE-862 이지 918 이 아니다), `home_url()` 류 고정
> 목적지 제외. **별표는 §H-7b 조건 — 가져온 본문이 호출자에게 돌아올 때만** 붙는다(그것이 Patchstack
> 이 실제로 받은 유일한 SSRF 모양이라서). 본문이 안 돌아오는 건은 여전히 출력되고 WPScan 행이다.
> `file_get_contents` 는 일부러 sink 에서 뺐다 — 로컬 경로 형태가 압도적이고(실측: wp-staging·
> surecart 가 첫 실행에서 바로 오탐), URL 로 쓰려면 `allow_url_fopen` 이 필요한데 Wordfence 는
> 그걸 common false positive 로 명시한다.

`wp_remote_get()` 은 검증을 **안 한다**. `wp_safe_remote_get()`(및 `_post/_head/_request`)만
`reject_unsafe_urls = true` 를 붙여 `wp_http_validate_url()` 을 태운다. 그 함수는
**`gethostbyname()` 으로 사설/루프백 IP 를 차단하고 포트를 80/443/8080 으로 제한**한다(로컬 코어 확인).
- ⇒ **`wp_remote_*` + 사용자 URL = 진짜 SSRF 후보. `wp_safe_remote_*` 면 내부망 SSRF 는 아니다.**
- ⇒ `download_url()` 은 내부적으로 `wp_safe_remote_get()` 이라 **SSRF 프리미티브로는 약하다.**
  그래서 sink 분류를 `ssrf` 가 아니라 `file_upload` 로 뒀다 — 이 함수의 진짜 가치는
  "공격자가 고른 원격 파일을 `wp_handle_sideload()` 옆에 떨어뜨리는" 체인의 머리다.
- **cURL 은 이 보호가 전혀 없다.** 플러그인이 `curl_*` 로 직접 쏘면 검증은 100% 플러그인 몫이다.
- 사냥터: 임포터/피드리더/oEmbed·미리보기, 이미지 프록시·아바타 캐시, 라이선스·업데이트 체크,
  웹훅 테스터, PDF/스크린샷 생성.
- **오탐 선소거(기존 A2 규칙)**: 목적지가 리터럴·상수·`home_url()` 이면 SSRF 아님.
  - ⭐ **본문(body)만 제어되는 것은 SSRF 가 아니다 — 2026-07-30 사용자 질문으로 명문화.**
    `wp-google-map-plugin` 의 `check_products_updates` 는 미인증에 가까운(구독자) 핸들러가
    `wp_remote_post($고정URL, ['body' => ['plugin' => $_POST['productslug']]])` 를 쏜다. 목적지는
    두 줄 위에서 리터럴로 고정이고 필터·옵션·연결이 전혀 없으므로 **CWE-918 이 아니라 CWE-862**
    (아웃바운드는 부수효과)다. 리포트에는 "SSRF" 대신 **"공격자가 사이트로 하여금 외부 요청을
    대신 보내게 만든다"** 로 쓴다.
  - **"가장 가까운 각도"도 자격이 없다:** `wp_remote_*` 는 기본 5회까지 리다이렉트를 따라가므로
    벤더가 내부 주소로 302 를 주면 사이트가 따라간다. 그러나 그건 **벤더 통제**이지 공격자 통제가
    아니다 → 제보자 관점에서 SSRF 로 주장 불가.
  - ⛔ **라벨을 틀리면 손해다:** Patchstack·Wordfence 는 **SSRF 를 명시 제외**한다. 미인가 건을
    SSRF 로 잘못 내면 venue 두 곳이 자동 탈락한다(정확도가 곧 접수 가능성이다).
- `getimagesize()` 는 원격 URL 도 받지만 **sink 로 넣지 않았다** — 업로드 핸들러에서
  `getimagesize($_FILES['x']['tmp_name'])` 형태가 압도적이라 상시 오탐이 된다. **수동 정독에서만** 본다.

### H-2. SQLi — magic quotes 를 통과하는 자리만 진짜다

전제는 위 **⚠ WP magic quotes** 항목 그대로. 그 필터를 통과하는 자리를 정확히 겨냥한다:
- **따옴표 없는 문맥** — `ORDER BY $col`, `LIMIT $n`, `= $id`, 테이블/컬럼 식별자, `IN (...)` 를
  `implode(',', $arr)` 로 조립한 경우. ← **여기가 실제 SQLi 가 사는 곳**
- 코드가 `wp_unslash()`/`stripslashes()` 로 **따옴표를 되살린 뒤** 쿼리에 넣는 경우
- 소스가 슬래싱을 안 받는 곳 — `php://input` 파싱 결과, 파일 내용, DB 값, `getallheaders()` 반환값 (⛔ **`$_SERVER['HTTP_*']` 요청 헤더는 여기 포함 안 됨** — `wp_magic_quotes()` 가 `$_SERVER` 전체를 슬래시한다; 2026-08-06 실측, 위 §G ⚠ 항목 참조)
- `$wpdb->prepare()` 를 **썼는데도** 터지는 형태: `'%s'` 처럼 이미 따옴표로 감싼 placeholder,
  `%d` 에 배열을 넘김, prepare 결과를 다시 concat.

### H-3. XSS — 미인증 도달 경로부터

engine0 의 echo 히트를 위에서부터 읽지 말고, **미인증 진입점에서 출발**해 역방향으로 본다:
- `wp_ajax_nopriv_` 핸들러가 응답에 입력을 그대로 담는가(특히 `wp_send_json` 아닌 raw echo/`die($msg)`)
- 공개 숏코드 속성, 공개 폼의 검증 실패 메시지, `$_SERVER['REQUEST_URI']`/`PHP_SELF` 를 form action 에
- **stored**: 미인증 제출(문의·후기·구독)이 저장돼 **관리자 화면에서 이스케이프 없이 출력**되는 형태.
  이 부류는 engine1b(2차 taint)가 담당이지만 실제 판정은 정독이다.
- 정직 표기: 관리자만 보는 화면의 저장형 XSS 는 **제출 가치가 있지만**(CSRF 없이 권한상승 경로),
  admin 전용 반영형 XSS 는 F 규칙대로 VDP 부적격에 가깝다.

### H-4. RCE — WP 에서 현실적인 경로는 5가지

`system/exec` 직결은 거의 없다. 실제로는:
1. **업로드 → `.php`/`.phar`/`.phtml` 착지**(H-5)
2. **LFI → include** (경로가 업로드 디렉터리나 로그로 향하면 RCE)
3. **PHP Object Injection** — 요청값을 `unserialize()`. **gadget chain 이 있어야** 실제 임팩트이므로
   "POI 존재"와 "RCE 확정"을 혼동하지 말 것(정직성). WooCommerce/번들 라이브러리 존재 여부를 본다.
4. **`call_user_func($_REQUEST['cb'], ...)`** — 콜백 자체가 요청에서 오는가만 본다(G-3: 인자만
   오염된 건 FP).
5. **`extract($_POST)` / `$$var`** — 인가 판정에 쓰는 지역변수를 덮어써 가드를 무력화.

### H-5. File upload — 게이트 4개를 순서대로 확인

1. **진입점이 미인증인가** (nopriv AJAX / `admin_post_nopriv` / `init` 훅 / open REST)
2. **확장자·MIME 을 누가 정하는가** — `$_FILES['x']['name']` 을 그대로 믿는가,
   `wp_check_filetype_and_ext()` 를 **거치는가**. `wp_handle_upload($file, ['test_form' => false])` 는
   nonce 검사를 끄는 것이지 타입검사를 끄는 건 아니다 — 하지만 `mimes` 를 직접 넘겨 **php 를 허용**하는
   플러그인이 실제로 있다.
3. **착지 위치** — `wp_upload_dir()` 밖(플러그인 자체 폴더·`wp-content/` 루트)이면 `.htaccess`/`index.php`
   보호가 없다. 실행 가능 경로인지 확인.
4. **원격 사이드로드 체인** — `download_url()` → `wp_handle_sideload()` / `media_handle_sideload()`.
   URL 은 검증돼도 **파일 이름·확장자는 응답의 `Content-Disposition`/URL 경로에서 오므로** 여기서
   확장자 검사가 빠지면 그대로 임의 파일 쓰기다.

### H-6. 리포트 표기

라운드 요약에 **다섯 클래스별로 무엇을 봤는지 한 줄씩** 남긴다. "후보 0" 과 "안 봄" 은 다른 말이고,
지금까지의 정직성 원칙(§커버리지 규율 5번)이 그대로 적용된다.
여기에 **H-7 의 "자격 있는 모양이 있었는지" 한 줄**을 함께 남긴다.
**BAC 줄은 A형/B형을 구분해 적는다**(§H-BAC): "A형 n건 강등(로그인게이트 저임팩트), B형 m건 추적".

### H-7-0. ⭐⭐ 2026-07-30 확장 — 수용 타입 전체를 사냥 목록에 올린다 (사용자 지시)

사용자가 **Patchstack accepted types 원문 + Wordfence High Threat/in-scope 원문**을 주며
"이 부분들에 대해 중점적으로 보게끔 추가해달라"고 했다. 원문은 [[POC_FORMAT.md]] §3-3 에 그대로 보존.

**기존 다섯 클래스(SSRF·SQLi·XSS·RCE·업로드) + BAC/IDOR/POI/LFI 에 더해, 이제 아래도 매 라운드 대조한다.**
괄호는 정독 중 확인해야 자격이 생기는 조건이다.

| 추가 클래스 | 무엇을 찾나 (grep 신호) | 자격 조건 |
|---|---|---|
| **Authentication Bypass** (WF High Threat) | `wp_set_auth_cookie` / `wp_set_current_user` 가 요청이 고른 사용자로 호출 · 토큰·해시를 `==`/`!=`/`strcmp` 로 비교(type juggling) | to Admin 이면 최상 등급. 설치수 25 이상이면 접수 |
| **Privilege Escalation** (WF High Threat) | `->set_role` · `add_role` · `add_cap` · `update_user_meta(*,'wp_capabilities')` · `grant_super_admin` · `wp_insert_user(role=요청값)` | **Contributor 이상** 획득이어야 함(Patchstack). Subscriber 획득은 미달 |
| **Arbitrary Options Update / Settings change** (WF High Threat) | `update_option($요청값, …)` — **옵션 이름까지 제어**되면 `users_can_register`+`default_role` 로 관리자 가입 | "WP 옵션/설정 + 사이트에 유의미한 영향". 플러그인 내부 플래그 토글은 약함 |
| **Arbitrary File Deletion** | `unlink` · `wp_delete_file` · `$wp_filesystem->delete` · `rmdir` | **경로+확장자 완전제어**. `wp-config.php` 삭제면 사이트 장악 |
| **Arbitrary File Download/Read** | `readfile`/`file_get_contents` + `Content-Disposition: attachment` | 같음(경로+확장자) + ⛔ **읽은 내용이 공격자에게 돌아와야 함 — 제3자 sink(벤더 API 등)로 나가거나 저권한이 못 여는 토큰 뒤면 file read 아님(§G-10)** |
| **Arbitrary Content Deletion** (WF in-scope) | `wp_delete_post/user/comment/term` · `$wpdb->delete` | 소유권 검사 없이 남의 콘텐츠를 지울 수 있어야 |
| **Plugin/Theme Install or Activation** | `activate_plugin` · `Plugin_Upgrader` · `switch_theme` | 저권한/미인증 도달이면 RCE 체인의 머리 |
| **XXE** | `simplexml_load_*` · `DOMDocument->loadXML` · `xml_parse` | 외부 엔티티 해석 + 파일 읽기 입증 |
| **Directory Traversal** (WF in-scope 별도 항목) | 기존 `path_traversal` | 경로 제어 입증 |
| **Information Disclosure** (WF in-scope) | 옵션·로그·백업 파일이 저권한에 노출 | Wordfence 는 `API Key Updates/Overwrites/Reads` 를 **제외** → "키를 읽었다"가 아니라 **그 키로 무엇이 되는지**로 써야 한다 |
| **Intentional Backdoor** (WF in-scope) | 하드코딩 계정·매직 파라미터·원격 코드 fetch | 드물지만 발견 시 최우선 |
| **DoS** (⚠ Patchstack **만** 조건부 수용) | 사이트 전체 크래시/디페이스 | "어떤 환경에서든 재현 + 과도한 입력량 비의존". **Wordfence 는 전면 제외** |

**툴킷이 이걸 강제한다 (2026-07-30):** 위 클래스들이 `rules.py` 의 sink 테이블에 들어갔고
(`privilege_escalation`/`auth_bypass`/`options_write`/`file_delete`/`content_delete`/`plugin_install`/`xxe`),
`triage.py` 가 **이름만으로 임팩트가 정해지는 것**(auth bypass·privesc·options update·RCE·plugin install)에
`+3.0`, **조건이 붙은 것**에 `+0.75` 를 얹는다. 그래서 "미인증 권한상승 1건"(10.0)이
"미인증 BAC 1건"(6.25)이나 "XSS 10건"(7.5)보다 위로 온다.
회귀 테스트: `python scripts/tests/test_triage.py` (순서를 고정하는 6케이스 포함).

### H-7. ⭐ VDP 수용 타입을 "제출 체크리스트"가 아니라 **사냥 조준선**으로 쓴다 (사용자 지시 2026-07-27)

사용자가 Patchstack 수용 타입 목록을 주며 **"이 취약점들에 대해 좀 더 정밀하게 진단해 달라"** 고 했다.
캐노니컬 원문은 [[POC_FORMAT.md]] §3-3 에 그대로 보존돼 있다(의역 표류 방지). 여기서는 **정독 중에
무엇을 확인해야 그 건이 실제로 자격을 얻는지**만 적는다 — 이게 이 지시의 핵심이다.

**⛔ 오해 금지 — 이건 "찾지 말라"가 아니라 "이왕이면 무게를 두라"다 (사용자가 2026-07-27 에 명시적으로
정정).** 처음 이 절을 쓸 때 최근 확정 3건(`upi-qr-…` 결제확인, `wp-migration-duplicator` 첨부유출,
`woo-rede` 주문상태조작)이 Patchstack 스코프 밖인 것을 **"실패 패턴"**이라고 적었는데, **틀린 서술이다.**
- 그 3건은 **전부 WPScan 으로 정상 제출되는 정당한 성과다.** 결제 우회·첨부 유출·주문 상태 조작은
  **계속 찾는다.** 미인증 BAC 는 여전히 자동화가 가장 못 보는 영역이고 이 프로젝트의 주력이다.
- 사용자 표현 그대로: **"아예 찾지 말라는 게 아니라, 진단할 때 이왕이면 VDP 되는 부분을 어느 정도
  중요시 여겨서 진단해 달라."**
⇒ 즉 이 절은 **필터가 아니라 가중치**다. 동률일 때 우선순위를 정하고, 이미 보고 있는 코드에서
**자격 있는 모양을 놓치지 않게** 하는 장치다. **자격 여부로 확정건을 버리거나 축소 보고하지 않는다.**

**클래스별로 "정독 중에 확인할 것" (충족되면 Patchstack 바운티 자격, 아니면 WPScan 행):**

| 타입 | 정독 중 확인 포인트 (미충족 = 자격 없음, 그래도 WPScan 제출) |
|---|---|
| **파일 업로드/삭제/다운로드** | **경로 + 확장자를 둘 다 공격자가 완전 제어**하는가. 서버측 확장자 화이트리스트가 있으면 **탈락**(이번 라운드 `motors` 가 그 예). 블랙리스트면 `phar`·`pht`·`php7`·`.htaccess` 누락을 찾아라 |
| **LFI/RFI** | 같음 — **경로+확장자 완전제어**. `.php` 가 강제로 붙는 형태는 확장자 제어가 없으니 자격 미달일 수 있다 |
| **BAC** | "미인가 쓰기"만으론 부족. **API 키·시크릿·비번 해시·백업/SQL 파일**에 닿아야 하고 **임팩트를 입증**해야 한다. ⇒ 정독 시 `get_option` 으로 **자격증명류 옵션을 읽어 출력하는 미인증 경로**를 특별히 노려라. **이게 §H-BAC 의 B형이다** — 로그인 게이트 저임팩트(A형)는 강등이고 이 조준선이 아니다 |
| **권한상승** | **Contributor 이상**을 획득해야 한다. Subscriber 획득은 미달 |
| **설정변경** | **WP 옵션/설정**이어야 하고 **사이트에 유의미한 영향**이 있어야 한다(플러그인 내부 플래그 토글은 약함). `users_can_register`+`default_role` 류가 전형적 |
| **XSS** | **사이트 전역 stored** 또는 **JS 가 실제 실행되는 reflected**. **contributor-level stored · HTML-only · nonce 끼는 reflected 는 전부 스코프 밖** ⇒ nonce 가 있으면 그 시점에 바운티 후보에서 내려놓아라 |
| **IDOR** | **첨부·티켓·이벤트·주문·예약과의 상호작용은 mVDP 전용**. PII 단독 유출도 미달 |
| **CSRF** | 위 accepted write 액션 중 하나로 **이어져야** 한다. 단독 CSRF 는 미달 |
| **DoS** | **사이트 전체 크래시/디페이스** + **어떤 환경에서도 재현** + **과도한 입력량이나 정상 기능에 의존하지 않을 것**(세 조건 전부) |
| **SQLi · RCE · PHP Object Injection** | 추가 조건 없음 — **가장 값어치 있는 조준선.** POI 는 gadget chain 유무를 정직하게 판단하되, 조건이 안 붙은 타입이라는 점은 기억할 것 |
| **SSRF** | ⚠⚠ **표준 Bug Bounty 프로그램에서 제외 — zero-day 또는 mVDP 등록 소프트웨어만 예외 (사용자 정정 2026-08-20b, 최신·확정).** zero-day(guideline 22.4)는 **full site compromise**(미인증/구독자/고객)를 요구하므로 SSRF 가 사이트 전체 장악까지 가는 드문 경우만 표준 수용이다 — 제3자 키 유출·포트 오라클은 미달. concrete impact 는 표준 통과가 아니라 zero-day/mVDP 판단에만 쓰인다 ⇒ 기본 **WPScan 행**. `venue.py`(`ssrf`=`PS-zeroday/mVDP-only`, `--zero-day` 면 CONDITIONAL). 아래 H-7b 참조 |

**⭐ H-7-w. 위 표는 Patchstack 기준이다 — Wordfence 의 `Common False Positive Reports` 는 별도로 본다
(2026-08-05, 원문 대조로 재작성한 뒤 추가).** 원문 전체는 [[POC_FORMAT.md]] §3-3 ④. 그때까지 우리 사본에
**약 20항목이 빠져 있었고**, 그중 여럿이 **engine 7 축이 직접 만들어내는 모양**이다. 축을 읽을 때 같이 본다:

| 축 | Wordfence 가 FP 로 못 박은 모양 | 그래서 어떻게 하나 |
|---|---|---|
| **upload** | `안전한 파일형식 안의 악성 콘텐츠`(.jpg 속 PHP) · `PDF 속 XSS` · `.php.png` 이중확장자 · 의도된 `.jpg/.png` 업로드 | `NO-EXT-CHECK` 는 **실행 가능한 확장자로 실제 쓸 수 있을 때만** 값이 있다. §H-7 의 "경로+확장자 완전제어"와 같은 말이고, 이제 **양쪽 venue 에 근거가 있다** |
| **authbypass** | **`2 Factor Authentication Bypasses`** | Wordfence 반려. 다만 **Patchstack 은 `Two Factor Authentication Bypass` 를 수용**한다 ⇒ **venue 가 갈리는 드문 케이스**. 축이 이 모양을 물면 Patchstack 로 보낸다 |
| **xss** | `High-level(Admin/Editor/Shop Manager) XSS requiring unfiltered_html` | 축의 site-wide 판정이 관리자 화면이면 Wordfence 행이 아니다 |
| **nonce** | `적절히 안전한 접근키/토큰을 인가에 쓰는 것` | "논스는 인가가 아니다"와 모순 아님 — **저권한자에게 노출되지 않는** 토큰이면 인가로 인정한다는 뜻. ⇒ `NO-GUARD` 를 찍어도 **누가 그 토큰을 읽나**를 실측해야 하는 이유가 하나 더 |
| (전 축) | `CVSS 3.1 < 4.0 이고 더 큰 임팩트로 못 잇는 건` · `사용자명 열거` · `이론적 취약점` | 대표 임팩트로 내세우지 말 것 |

또 out-of-scope 쪽에 **SSRF via DNS Rebinding 의 괄호**가 있다: `wp_safe_remote_*` 나
`wp_http_validate_url()` 을 쓰고 있으면 **Wordfence 는 SSRF 로 안 본다.** ⇒ SSRF 후보는 §H-7b(본문
반환 여부) 전에 **어떤 HTTP 스택인지**부터 확인한다. 그 확인은 이미 다른 이유(인터셉터가 raw cURL 을
못 막는다)로도 하고 있으므로 **같은 한 줄이 두 판단을 준다.**

**⚠ H-7a. `guard_sweep --sensitive` 의 "credential option 도달"은 두 가지 형태로 자주 헛친다 (2026-07-27 2회 연속).**
스윕은 `get_option('..._api_key')` 가 **함수 본문에 등장하는지**만 본다. 실제로 그 값이 **응답에 담기는지**는
dataflow 문제라 안 본다. 정독에서 아래 둘을 먼저 배제하라 — 둘 다 **자격 없음**이다:
- **불리언으로만 노출**: `'has_api_key' => ! empty( get_option('..._api_key') )` — 키가 아니라 **존재 여부**만
  반환한다. (`ai-search 1.25.0` 의 미인증 `/settings` 가 이 형태였다.)
- **내부 비교용**: 키를 읽어 외부 API 호출이나 서명 대조에만 쓰고 응답에는 안 담는다.
  (`blockonomics 3.9.1` 의 `get_callback_url()` 이 이 형태 — 그런데 **같은 함수의 다른 줄이 진짜 결함**이었다.)
**⇒ 스윕 히트를 읽을 때 물어야 할 것은 "이 옵션을 읽나?"가 아니라 "이 값이 응답/출력에 도달하나?"다.**
그리고 blockonomics 사례처럼 **히트 이유가 틀려도 그 함수에 다른 결함이 있을 수 있으니 함수 전체를 읽는다.**

**⚠ H-7b. SSRF 는 "본문이 돌아오느냐"와 "venue"로 갈린다 (2026-07-27 제출 결과, 2026-08-20b venue 확정).**
- 스킴+호스트+경로 전부 제어 + **본문을 그대로 반환**(read-SSRF) = concrete impact (예: `lastudio-element-kit`).
- 호스트 라벨 하나 + 스킴 고정 + **에러 문자열만 반사**(blind SSRF) = concrete impact 미달.
- **⚠⚠ 어느 쪽이든 SSRF 는 Patchstack 표준 프로그램에서 제외** — zero-day(full site compromise) 또는 mVDP 등록만 예외. 기본 venue 는 **WPScan**.

**정독 중 물을 것:**
1. **venue:** SSRF → WPScan 기본. Patchstack 은 zero-day/mVDP 만. `venue.py` 가 `PS-zeroday/mVDP-only` 태그.
2. **스킴 제어:** `https://` 고정이면 `169.254.169.254`(IMDS, 평문 HTTP 전용) 도달 불가 — 과장하지 말 것.
3. **에러 반사 ≠ 임팩트:** `cURL error 7` 은 포트 오라클이지 concrete impact 가 아니다.
4. **CVSS 부풀리기 금지:** `S:C`/`I:L` 을 근거 없이 올리면 리스코어에서 탈락한다.
5. **⭐ `Host` 헤더도 SSRF 소스다 — sink 만 보면 통째로 놓친다 (2026-07-30, `hide-my-wp 7.0.08` 실측 확정).**
   taint 엔진은 `$_GET`/`$_POST` 를 소스로 보지만 이 건의 목적지는 **`$_SERVER['HTTP_HOST']`** 였다:
   `getCurrentURL()` 이 `'http://' . $_SERVER['HTTP_HOST'] . REQUEST_URI` 로 URL 을 만들고,
   경로 역매핑 함수가 **그 호스트를 유지한 채** URL 을 재조립하고, 프록시가 `wp_remote_get/post`(safe 아님)로
   쏜 뒤 **응답 헤더·본문을 그대로 echo** 했다 → 미인증 read-SSRF.
   ⇒ 정독 시 물을 것: **"이 플러그인이 자기 사이트 URL 을 `home_url()` 로 만드나, `HTTP_HOST` 로 만드나?"**
   후자면 그 URL 이 흘러가는 모든 `wp_remote_*`/`curl_*` 가 SSRF 후보다. `grep -n "HTTP_HOST" <plugin>` 한 줄로 시작한다.
   판정 방법: **랩 밖에서** `curl -H "Host: <내부호스트>" http://localhost:8080/<경로>` 를 쳐서
   (a) 그 내부 호스트를 **직접은 못 닿는다**는 대조군과 (b) 돌아온 본문의 **서버 서명이 사이트와 다르다**는
   지문 두 개를 같이 보인다. 응답코드가 아니라 **바이트의 출처**가 증거다.

**⇒ 실무 규칙 네 개:**
1. **T1/T2 정독을 시작할 때 "이 플러그인에서 자격 있는 모양이 나올 수 있는 자리"를 먼저 물어라** —
   자격증명 옵션을 뱉는 미인증 엔드포인트 / 확장자까지 제어되는 파일 연산 / `unserialize` / 직접 SQL 조립 /
   `update_option` 으로 WP 코어 옵션을 건드리는 경로. **먼저 볼 뿐, 다른 것을 안 본다는 뜻이 아니다.**
2. **정독 순서의 타이브레이커로 쓴다.** 표면점수가 비슷한 두 플러그인이면 자격 있는 모양이 있어 보이는
   쪽을 먼저 읽는다. 이미 읽고 있는 코드에서 **BAC 를 발견하면 거기서 멈추지 말고 "이 경로로 자격증명·
   백업·해시에 닿나?"를 한 번 더 묻는다** — 같은 버그가 한 단계 더 가면 자격을 얻는 경우가 있다.
3. **자격 미달이어도 확정건은 그대로 보고하고 기록한다** — 자격은 **venue 판단**이지 취약점 판정이 아니다.
   결제 우회·주문 조작·첨부 유출은 **WPScan 으로 계속 제출한다**(§3-3). **부풀려서 끼워맞추지 말 것**(F 정직성).
4. **라운드 요약에 "자격 있는 모양이 있었는지"를 한 줄 남긴다** — 0건이면 그것도 정보다.

**⛔ H-7c. "자격 있는 모양 0건" 은 스윕으로 세지 않으면 쓰지 못한다 (2026-07-27, 사용자 질문으로 드러남).**
그 라운드에서 나는 H-7 을 **정독 렌즈로만** 썼다 — T1/T2 를 읽으며 자격 있는 모양을 물었고, 요약에
"자격 0건" 이라 적었다. 결론 자체는 나중에 스윕으로 확인해 보니 맞았지만, **그때의 근거는 "엔진이
조용했다" 였다.** 그건 규칙 0-b 가 말하는 **조용한 0** 그 자체다. 특히 **`guard_sweep --sensitive` 는
H-7 의 BAC 자격 기준을 그대로 구현한 플래그인데 안 붙였다** — 도구가 이미 있는데 안 쓴 것이다.
**⇒ 라운드를 닫기 전, 아래를 전수(30개)로 돌리고 그 출력 수치를 요약에 적는다. 양성 대조군 필수.**
```bash
# 1) BAC 자격(민감객체 도달) — H-7 전용 플래그
for s in $(tr -d '\r' < scripts/_slugs_<round>.txt); do
  python scripts/guard_sweep.py platforms/wordpress/plugins/$s --sensitive; done
# 2) 무조건 수용 3종 + 조건부 2종 (반드시 Bash grep -r; Grep 툴은 .gitignore 존중 → 조용한 0)
cd platforms/wordpress/plugins
grep -rIn --include=*.php "function " $DIRS | wc -l                       # 양성 대조군
grep -rIn --include=*.php "unserialize *(" $DIRS | grep -v maybe_unserialize   # POI
grep -rIn --include=*.php -e 'extract *( *\$' -e 'call_user_func[_a-z]* *( *\$_' $DIRS # RCE  ← ⚠ H-7d 참조
grep -rIn --include=*.php '\$wpdb->\(query\|get_\)' $DIRS | grep '\$' | grep -v prepare   # SQLi
grep -rIn --include=*.php -i 'order by *\$\|limit *\$' $DIRS              # SQLi: quote-free 문맥
grep -rIn --include=*.php "update_option *( *['\"]\(users_can_register\|default_role\|admin_email\|siteurl\|home\|blogname\)['\"]" $DIRS  # settings change
grep -rIn --include=*.php "\->add_cap *(\|\->set_role *(\|wp_update_user" $DIRS  # privesc
```
- **읽는 법:** 히트 수가 아니라 **"공격자가 그 값을 정하는가"** 로 판정한다. 실제로 이 스윕의 히트는
  대부분 리터럴이었다 — `ORDER BY $sort` 는 바로 윗줄이 `$sort = 'end_date DESC, s.id DESC';`,
  `prepare(... ORDER BY {$order_by} ...)` 의 `$order_by` 는 switch 안의 리터럴,
  `update_option('siteurl')` 은 **core wp-login.php 를 포크한 코드의 `RELOCATE` 블록**(wp-config 상수 필요),
  `extract()` 는 전부 `shortcode_atts` 고정키라 변수덮어쓰기가 안 된다.
- **2차 POI 는 writer 를 봐야 판정된다.** `unserialize(get_option(X))` 를 미인증 핸들러에서 봤다면
  거기서 멈추지 말고 **X 를 쓰는 코드**를 찾아라. (`paytium` 이 그 형태였는데 writer 가 키를
  `sanitize_key()`, 값을 `(int)` 로 넣어 gadget 주입이 불가능했다 → FP.)

**⛔ H-7d. 이 스윕의 RCE 패턴이 여러 라운드 동안 조용히 0 을 뱉고 있었다 (2026-07-28 발견, 자기 도구 실패).**
위 RCE 줄은 원래 **큰따옴표**로 감싸여 있었다:
```bash
grep ... "extract *( *\$\|call_user_func[_a-z]* *( *\$_" $DIRS      # ← 망가진 원본
```
bash 가 큰따옴표 안의 `\$` 를 **`$` 로 바꿔서** 넘기고, GNU grep 은 `\|`(교대) 바로 앞의 `$` 를
**행끝 앵커로 해석**한다. 즉 grep 이 실제로 찾은 것은 "`extract(` 로 **끝나는 줄**"이라 **영원히 0** 이었다.
- **실측 대조 (2026-07-28 라운드, 같은 30개 대상):** 망가진 패턴 **0건** vs 고친 패턴 **45건**.
  그 45건 안에 이 라운드의 최고가치 표면인 `blog-designer-pack` 의
  **미인증 핸들러 안 `extract($atts)`**(`$atts = json_decode($_POST['shrt_param'])`)가 들어 있었다.
- ⇒ **과거 라운드 요약에 적힌 "RCE 0" 은 근거가 아니다.** 엔진이 조용했던 게 아니라 **질문이 잘못**됐다.
  규칙 0-b(조용한 0)의 가장 값비싼 형태이고, 하필 그 규칙을 강제하려고 만든 스윕 자신이 범인이었다.
- **고친 형태 — 패턴마다 `-e` 와 홑따옴표를 쓴다**(`\|` 교대를 아예 없애면 앵커 오해가 구조적으로 불가능):
  ```bash
  grep -rIn --include=*.php -e 'extract *( *\$' -e 'call_user_func[_a-z]* *( *\$_' $DIRS
  ```
- **일반 규칙 두 개:**
  1. **grep 패턴은 홑따옴표로 쓴다.** 큰따옴표 안의 `\$`·`\\` 는 bash 가 먼저 먹는다.
  2. **`\|` 로 교대를 엮지 말고 `-e` 를 여러 번 준다.** BRE 에서 `$`·`^` 는 교대 경계에서 앵커로 승격되어
     조용히 아무것도 안 맞는다.
- **양성 대조군만으로는 이걸 못 잡는다.** `function ` 대조군은 24,794 로 정상이었다 — 스윕이 파일을
  읽고는 있었으니까. **대조군은 "읽었는가"를 증명하지 "패턴이 맞는가"를 증명하지 않는다.**
  ⇒ 새 패턴을 추가하거나 고칠 땐 **반드시 맞아야 하는 알려진 샘플 하나**로 먼저 때려 보고 넣는다.

**⛔ H-7e. `guard_sweep.py` 자신의 사각 두 개 — 둘 다 "그럴듯하게 틀린 답"이었다 (2026-07-29 라운드에서 발견·수정).**
규칙 0-b 의 두 얼굴을 한 라운드에서 같이 봤다: **조용한 0** 과 **가짜 초록불**.
1. **네임스페이스 콜백을 못 봤다 → 진입점 0건.** `ads-txt` 는 전부
   `add_action('admin_post_adstxt-save', __NAMESPACE__ . '\save')` 로 등록하는데, 등록 정규식의
   평문 대안이 `'…'` 통짜 문자열만 받아서 **`# ads-txt: 0 entry point(s) scanned`** 가 나왔다
   (실제로는 wp_ajax 3 + admin_post 2 = 5건). "표면 없음"으로 읽힌다.
   → `_NS_CALLBACK` 추가(`__NAMESPACE__ . '\fn'` 과 `'Ns\fn'` 리터럴 둘 다). 지금은 5건으로 나온다.
2. **이름 붙은 `permission_callback` 을 가드로 셌다 → `[guarded]` 오표기.** `woo-razorpay` 는 공개
   1CC REST 라우트 7개를 `permission_callback => 'checkAuthCredentials'` 로 등록하는데, 그 함수의
   본문 전체가 `return true;` 다(`includes/api/auth.php:10-13`). 즉 **`__return_true` 를 길게 쓴 것**인데
   스윕은 "가드 있음"으로 보고했다 — 미인증 라우트를 초록불로 칠한 셈이다.
   → `perm_callback_is_open()` 이 이름을 함수 인덱스로 해석해 **본문을 읽는다.** 지금은 7개 전부 `[OPEN]`.
- **규칙:** `permission_callback` 이 **존재한다**는 사실은 가드의 증거가 아니다. **무엇을 반환하는지**를 봐야 한다.
  등록부만 보고 "가드 있음"이라 적지 말 것.
- 회귀 테스트: `python scripts/tests/test_guard_sweep_blindspots.py` — 위 두 케이스가 **반드시 잡혀야
  한다**는 것과, 진짜 `current_user_can` 콜백은 **open 으로 오분류되면 안 된다**는 것을 함께 검사한다.

### H-8. ⭐⭐ 워디펜스 모드 — 사냥 조준선을 Wordfence 스코프로 재조준한다 (사용자 지시 2026-09-12)

세션이 `"워디펜스 모드"`(또는 `"wordfence모드"`/`"wf모드"`)라고 하면, 위 §H·§H-7 의 조준선을 **Wordfence 가
실제로 접수하는 클래스로 좁히고, 그 클래스만 사냥한다 — WPScan 에나 낼 건 아예 찾지 않고(아래 ⛔) 그 예산을
VDP 범위의 고가치 타입에 더 쓴다 (사용자 지시 2026-09-12).** Wordfence 스코프는 WPScan/Patchstack 과 다르고,
**설치수 하한이 타입 + 리서처 티어에 따라 달라진다.** 파이프라인은 VDP 모드와 같다(대상 10개 서브에이전트 팬아웃). 단일 진실 소스는
`scripts/rt/wordfence.py`(`scope_crosshair`/`is_oos_vendor`); `pick_targets --wordfence` 가 크로스헤어를
출력하고 `venue.py --wf-tier` 가 같은 상수로 제출 게이트를 건다. 캐노니컬 스코프 원문은 [[POC_FORMAT.md]] §3-3 ④.

**⛔⛔ 심각도(=설치수 하한)는 (클래스 × 권한) 두 축이다 (사용자 정정 2026-09-16).** Wordfence 의 Critical/High
예시 목록은 **같은 고임팩트 클래스라도 미인증이면 Critical(≥25), Subscriber/Customer 면 High(≥500)** 로 갈린다.
클래스만으로 하한을 정하면 안 된다 — 2026-09-16 라운드에서 SQLi·Stored XSS 를 flat ≥500 으로 잡아 **<500 대상의
미인증 SQLi/Stored XSS 를 잘못 스코프 밖으로 떨궜다.** 단일 진실 소스: `rt/wordfence.severity_floor(vtype, priv, tier)`.

**밴드×권한×티어로 무엇이 접수되나 (사용자는 Standard 티어):**

| 심각도 | 설치수 하한 | 권한 | 클래스 |
|---|---|---|---|
| **Critical** | **≥25** (티어 무관) | **미인증** | RCE · 업로드→RCE · **임의 파일 읽기/삭제**(파일종류 무관) · 임의 옵션 변경 · 권한상승 · **SQLi** · **Stored XSS** · Missing-Auth→치명적 데이터 · 관리자 인증우회 |
| **High** | **≥500** (티어 무관) | **Subscriber/Customer** | 같은 고임팩트 클래스의 저권한 버전 — RCE · 업로드→RCE · 파일 삭제/읽기 · **관리자 권한상승** · **SQLi** · **Stored XSS** · Missing-Auth→치명적 데이터 |
| **그 외 (저심각도)** | **티어 하한** (Standard ≥50,000 / Resourceful ≥10,000 / 1337 ≥500) | 무관 | reflected XSS · 비-PHP/제한 업로드 · RCE·임의읽기로 안 잇는 LFI/RFI/traversal · **비관리자(authenticated) 권한상승/인증우회** · 민감정보노출 · gadget 있는 POI · 백도어 |

- ⭐ **핵심:** `<500` 밴드에서 스코프 밖은 **같은 클래스의 "저권한(구독자/고객) 버전"과 저심각도 클래스뿐**이다 —
  **미인증 SQLi·미인증 Stored XSS·미인증 임의 파일 읽기/삭제·미인증 권한상승·Missing-Auth→치명적 데이터는
  Critical(≥25)로 여전히 IN.** (예전 서술 "밴드가 25~10000 이면 Stored XSS/SQLi 는 ≥500 구간만" 은 **틀렸다** —
  그건 저권한 버전에만 맞고, 미인증 버전은 밴드 전체에서 IN 이다.) 25~999 는 wp.org 등재 조건이지만 자동 충족.
- ⛔ **WPScan 전용은 아예 사냥하지 않는다 — 예산을 ✔ 클래스로 돌린다 (사용자 지시 2026-09-12).** 설치수 무관
  항상 스코프 밖: SSRF(전 형태 — `wp_safe_remote_*`/`wp_http_validate_url` 쓰면 취약점 자체 부정) · CSRF ·
  Missing Authorization · IDOR · Open Redirect · 모든 DoS · **비즈니스 로직(결제/가격/주문 조작)** · gadget 없는
  POI · API 키 · 기본 정보노출 · 제한적 업로드 · clickjacking. **여기에 더해, 이 밴드에서 티어 하한 미달인
  in-scope 타입(위 표 3행이 ✘ 인 경우)도 WPScan 전용이므로 함께 뺀다.** 서브에이전트 팬아웃 프롬프트는 이
  클래스들을 **찾지 않게** 하고, 남는 정독 예산을 전부 위 ✔ 버킷(= VDP 범위의 고가치 타입)에 몰아 더 깊이
  판다. **이건 §H-7 의 "가중치지 필터 아님" 규칙과 다른, 워디펜스 모드 한정 하드 규칙이다** — §H-7·기본·VDP·
  mVDP 모드에선 그 절 그대로 WPScan-전용도 계속 찾고 WPScan/Patchstack 로 제출한다. **정직성 예외:** ✔ 클래스를
  읽다 **우연히** 확정한 WPScan-전용 건을 조작해 없는 것으로 만들지는 않는다 — 다만 그것을 찾으러 가거나 그것
  때문에 라운드를 열어두지 않는다.
- **권한:** 미인증 / Subscriber / Customer 만 접수. Contributor·Author = 중간권한 = 제외, Administrator·Editor·
  Shop Manager = PR:H = 제외 (`venue.py` 가 강제).
- **벤더 제외:** Automattic · Yoast · Google · Facebook · SiteGround · WordPress core — `pick_targets` 가 선정에서
  빼고 `venue.py` 가 백스톱한다.
- **신선도 필터 없음:** Wordfence 는 방치 기간과 무관하게 CVE 를 발급한다 → `--vdp`(3년) 안 붙인다.
- 라운드 요약에 **크로스헤어 줄을 그대로 옮긴다**(커버리지 규율 5번). 회귀 테스트: `python scripts/tests/test_wordfence.py`.

---

## I. ⭐ 확정에서 멈추지 않는다 — 에스컬레이션 패스 (사용자 지시 2026-07-27)

> "앞으로도 취약점을 찾고 끝이 아니라 **그 취약점으로 뭘 할 수 있는지 생각해서 CVSS 를 높게 가져갈 수
> 있게** 해줘."

**동적 확정(engine3)이 끝났다고 그 건이 끝난 게 아니다.** 확정 직후 아래 5단계를 반드시 한 번 더 돌린다.
이건 선택이 아니라 라운드 마감 절차의 일부이며, 결과(올랐든 안 올랐든)를 요약에 한 줄 남긴다.

### I-0. ⛔ 선택이 아니다 — 게이트가 강제한다 (사용자 지시 2026-07-28)

> "**항상** 체이닝을 통해서 더 심각한 취약점으로 이어질 수 있는지 앞으로 확인해줘."

**`coverage_reconcile.py` 가 CVE 실사와 똑같이 게이트로 잡는다.** 2026-07-28 이후 확정건에
체이닝 결론이 없으면 `GATE: FAIL (..., CHAIN-MISSING=n)` 이고 라운드를 닫을 수 없다.

- **통과 조건**: `dynamic.escalation_attempted` 에 내용이 있거나, `verification[].method` 에
  `escalation` / `chain` 이 들어간 항목이 있을 것. 공백 문자열은 기록이 아니다.
- **"안 올랐다"도 유효한 결론이다.** 게이트가 보는 건 "시도하고 적었는가"이지 "올랐는가"가 아니다.
  무엇을 시도해서 왜 안 됐는지 적으면 통과한다(예: §I-2c 의 예약글 가설 기각).
- **컷오버 `CHAIN_GATE_SINCE = 2026-07-28T13:00:00`** — 그 이후 확정되는 건부터 적용한다.
  이미 닫힌 라운드는 내 것이든 협업자 것이든 전부 면제다(소급하면 남의 완료된 작업이 빨간불이 되고,
  그러면 사람들이 게이트를 끄거나 무시한다 = 게이트의 죽음).
  출력은 **면제와 기록을 반드시 구분**한다: 면제 2건을 '기록됨 2건'으로 세면 없는 근거를 있다고
  말하는 것이고, 그건 이 게이트가 막으려는 바로 그 실패다.
- **회귀 테스트가 붙어 있다**: `scripts/tests/test_chain_gate.py` 는 *반드시 막아야 하는* 3케이스
  (기록 없음 / 공백 문자열 / 무관한 method 만)를 포함한다. 게이트를 고칠 땐 이 테스트를 같이 돌린다 —
  **항상 통과하는 검사는 없느니만 못하다**(규칙 0-b).

체이닝은 심각도를 *올리는 기교*가 아니라 **임팩트를 틀리게 적지 않기 위한 필수 단계**다
(실측: `paytpv` "주문 1건 토큰 덮어쓰기 8.2" → 체이닝 후 "전 고객 식별자 열거+저장카드 삭제+토큰 이식 8.7").

### I-1. 다섯 단계

1. **같은 함수·같은 라우트를 끝까지 다시 읽는다.** 확정건 주변에 **더 큰 게 있다.**
   실적: `patreon-connect` 오픈 리다이렉트(4.3)를 확정하고 그 함수를 체이닝 관점에서 다시 읽다가
   **같은 미인증 라우트의 다른 분기**에서 nonce 없는 자격증명 덮어쓰기(7.1)를 찾았다. 원래 건은
   그 함수의 **작은 쪽**이었다.
2. **얻은 프리미티브를 "사용처"로 추적한다.** "설정이 바뀐다"에서 멈추지 말고 **그 옵션 이름을 grep 해
   어디서 읽는지** 본다. 임팩트는 write 지점이 아니라 read 지점에 있다.
   실적: `patreon-client-id` 를 grep 하니 `patreonMakeLoginLink()` 가 그걸로 OAuth 인가 URL 을 만든다 →
   "설정 변경"이 **"사이트의 로그인 흐름이 공격자 앱으로 향한다"** 로 바뀌었다.
3. **2차 단계를 찾는다.** 이 프리미티브로 다음에 뭘 할 수 있나. 특히
   **토큰/자격증명 → 그 토큰을 쓰는 기능 → 그 기능이 쓰는 sink** 체인.
   실적: 탈취한 creator 토큰 → 포스트 임포터 → `remove_filter('content_save_pre','wp_filter_post_kses')`
   직후 `wp_insert_post(post_status='publish')` = **사이트 전역 stored XSS**.
4. **도달 조건을 경우로 나눠 실제로 시험한다.** "된다/안 된다"가 아니라 **어떤 사이트에서 되나**.
   실적: `patreon-campaign-id` 는 **비어 있을 때만** 채워지고 지우는 코드가 없다 → **미연결 사이트**는
   클릭 1회로 캠페인 정체성까지 자동 장악, **이미 연결된 사이트**는 연동 파괴에서 멈춘다. 이 구분을
   실측하기 전엔 임팩트를 한 문장으로 쓸 수 없다.
5. **점수는 범위로 내되 바닥값에 이름을 건다.** 항상 성립하는 것 = 주장값, 조건부 상한 = 근거와 함께 병기.
   `submit.md` 의 CVSS 칸과 KB `cvss` 필드에 **셋 다** 적고 각각 무엇을 세는지 밝힌다.

### I-2. ⛔ 에스컬레이션은 부풀리기가 아니다

**랩 대역(stub/interceptor)이 진짜 서비스보다 관대하면 임팩트가 조작된다.** 스텁은 진짜 API 가 거절할 것을 똑같이 거절하게 만든다 — 토큰·소유권·ID 를 검사하지 않는 스텁으로 얻은 "성공"은 증거가 아니다. **점수를 올렸으면 그 근거가 스텁의 관대함이 아닌지 먼저 의심한다.**

### I-2b. ⭐ 순차 ID 프리미티브는 전수 워크를 실측한다 (2026-07-28)

표적 선택자가 순차 정수/추측 가능한 키면 **N=1 재현은 절반짜리다.** 서로 다른 소유자 N명을 심고 워크를 돌려 (a) 무엇이 새어나오는지 (b) 무엇이 파괴되는지 (c) 무엇이 남는지를 **각각** 본다 — 임팩트 클래스가 바뀐다(실측: `paytpv` "주문 1건 토큰 덮어쓰기" 8.2 → "전 고객 식별자 열거+저장카드 삭제+토큰 이식" 8.7).
**막힌 것도 반드시 적는다** — **"여기까지 되고 여기서 막힌다, 막은 건 이것"** 이 제출물에서 가장 강한 문장이다.

### I-2c. 가설은 실측으로 기각한다 — 그리고 기각 실험의 부산물을 버리지 않는다 (2026-07-28)

코어 동작을 추론으로 판단하지 말고 실제로 쏴본다. **기각하려고 돌린 실험이 범위를 넓혀 주는 일이 잦다** (실측: `fv-player` 예약글 전이 가설 기각 → 같은 응답에서 전 미공개글 노출 발견). **음성 결과도 반드시 기록** — 안 그러면 다음 라운드가 같은 걸 또 시도한다.

### I-2d. ⛔ 부정 결론도 실측이 필요하다 — 추론으로 닫으면 더 큰 버그를 덮는다 (2026-07-29)

1. **§I-1 1단계의 "함수를 끝까지 다시 읽는다" 는 확정한 sink *뒤쪽* 코드를 포함한다.** 실측: `auxin-elements` 를 "쓰기 없음"으로 닫았는데 확정 sink 3줄 아래에 미인증 LFI(CVE-2023-37888 불완전 패치)가 있었다.
2. **부정 주장("더 못 올린다", "XSS 아니다")도 긍정과 같은 수준으로 검증한다.** 추론으로 적으면 다음 라운드에 **"거긴 이미 봤다"** 는 잘못된 신호가 된다.

### I-3. 요약·제출물 표기

- 라운드 요약에 확정건마다 **"에스컬레이션 패스 결과"** 한 줄: 올랐으면 무엇으로/얼마나, 안 올랐으면
  **무엇을 시도해서 안 됐는지**(예: sign-up-sheets — 대량삭제 ✗(Lax), 다른 post type ✗, 미인증 단독 ✗ → 6.5 유지).
  **"안 올랐다"도 결과다.** 시도 안 한 것과 구별해서 적는다.
- 올릴 수 있었는데 안 올린 것(예: 되돌릴 수 없는 삭제를 `A:L` 로 얹으면 7.1)은 **왜 안 올렸는지**까지 적는다.
  근거 없이 맞추는 건 F 정직성 위반이고, 리뷰어가 재분류해서 리젝한다.
- venue 는 임팩트가 바뀌면 **다시 판정한다.** 위 patreon 건은 에스컬레이션 전엔 Patchstack 원천제외
  (open redirect) 였다가, 후엔 **CSRF → accepted write(설정변경)** 로 **스코프 안**이 됐다.

---

## precision.py — 3단계 자동 정밀 후처리 (§3)

`pipeline.scan_plugin()`의 `cross_verify` 직후 실행. 반복 오탐을 `likely_false_positive`로 자동 강등하고 접근제어 경계를 태깅한다(보수적 — 실제 버그 숨김 방지, 재현율 손실은 4·5단계가 커버):
- **A1 벤더 경로**(freemius/cmb/redux/vendor/`<이름>_vendor`…) → 억제.
  `jetpack_vendor/` 처럼 **접두사 붙은 vendor 디렉터리**도 2026-07-25(R46)에 추가했다 — jetpack-search 후보 11건이
  전부 Automattic 자체 번들(`jetpack_vendor/automattic/*`)이었는데 `vendor` 앵커에 안 걸려 그대로 올라왔다.
- **A2 하드코딩 호스트 SSRF/오픈리다이렉트** (리터럴/상수, 1-hop 변수추적, `home_url()` 동일출처) → 억제
- **A3 죽은 코드**(`/* */` 블록 주석 안) → 억제
- **A4 라인 전체 정제**(`echo wp_json_encode(...)`/`esc_html(...)`/`absint(...)`, `->prepare(`) → 억제
- **A5 리터럴 파일읽기**(`file_get_contents('php://input')`=요청본문 읽기, 리터럴 경로 `readfile('/x')`/`include('lit')`) → LFI 아님, 억제 (2026-07-21 라운드에서 webhook 핸들러의 php://input이 ~50건 LFI 오탐 유발 → 추가)
- **C 접근제어 태깅**: 진입점(nopriv/authed/rest-open) + 소유권/capability guard 주석 → 소유권 게이트된 상태변경 sink는 미인증 도달 불가로 강등

회귀검증: KB 정답셋(확정 7 + 수동 오탐 다수)으로 "오탐 억제 & mycred 확정 BAC 생존"을 검증(`scripts/tests/test_precision.py` 패턴).

## authz.py(engine4) 강화 — 누락 인가 + 공개 nonce 탐지
1·2단계 접근제어 감사의 정탐력을 위해:
- **nonce ≠ 인가**: 미인증(`nopriv`) 핸들러에서 nonce는 로그아웃 사용자 전원 공유하는 공개 토큰 → 인가 경계로 치지 않는다. 실효 가드는 **capability/ownership/login**뿐. (이전엔 nonce를 가드로 오인해 projectopia 계정탈취를 놓쳤음)
- **민감 sink 확장**: `wp_set_auth_cookie`(세션 발급=계정탈취)·`wp_set_password`·`add_creds`(포인트)·파일쓰기·직접 DB write 추가.
- **공개 nonce 탐지**: 핸들러가 검증하는 nonce action이 플러그인의 `wp_create_nonce`/`wp_nonce_field`로 발급되면(페이지 방문자가 취득 가능) → HIGH.
- **ownership = 비교**: `$user->ID != $user_id` 같은 실제 비교만 소유권 가드로 인정(단순 `->post_author` 읽기는 아님).
- 회귀검증: mycred 미인증 임포트 + projectopia 계정탈취를 잡고, 소유권 가드된 형제 함수는 안 잡음(`scripts/tests/test_authz.py`).

---

## dataflow.py — engine1b 함수간/2차 taint (§3)

engine1(`scanner.py`)의 문서화된 한계 = "단일 파일·거의 한 줄 taint". engine1b는 그 흐름을 실제로 모델링한다(전문 PHP 파서가 아니라 **경량 문장/데이터흐름 모델** — 정직 원칙):
- **다단계 대입**: `$a=$_GET['x']; $b=$a; $c="p".$b; sink($c);`
- **문자열 concat/보간**: taint 피연산자 하나면 전체 오염.
- **함수간(interprocedural)**: `foo($_GET['x'])` → 콜그래프 fixpoint로 `foo($p)`의 `$p` 오염 전파 → `foo` 내부 sink 도달. 파일 경계도 넘음.
- **2차(second-order)**: `update_option('k',$tainted)` … 이후 `get_option('k')` 읽어 sink 도달(stored XSS / 2차 SQLi).
- 고재현(over-approx) 설계. 정밀도는 cross-verify(semgrep)+precision+수동이 담당. 성능: 문장을 **로드 시 1회** 토큰화 후 집합연산 fixpoint(핫루프에 regex 없음), 플러그인당 함수/반복/크기 상한. `--no-dataflow`로 끌 수 있음.
- verdict: 다른 엔진과 합의 시 `likely_true_positive`, engine1b 단독이면 `likely_true_positive_dataflow`(🟢).
- 회귀: 다단계/concat/함수간/파일간/2차/정제-kill/하드코딩 7종(`scripts/tests/test_dataflow.py`).

## dynamic.py — engine3 BAC 미인증 자동확정 (§5)

BAC(누락 인가)의 확정 질문은 "입력이 sink에 닿나"가 아니라 **"로그아웃 요청이 민감 핸들러를 실행하나"**. 그래서 별도 프로버:
- **쿠키·논스 없는** 클라이언트로 nopriv ajax/admin-post/open-REST 진입점을 때린다.
- 응답을 WP 표준 거부 baseline(`-1`/`0`/403/"forbidden"/존재하지-않는-action 대조)과 분류: `executed`(핸들러가 로그아웃 사용자에게 실제 출력) → **confirmed**, 전부 거부 → not_confirmed(오탐 증거이지 안전증명 아님).
- `authed-ajax`(저권한 subscriber+)는 로그아웃 프로버로 확정 불가 → `unreached`로 정직 표기(저권한 계정으로 검증하라고 안내).
- 이번에 수동 확정했던 mycred 미인증 임포트 클래스를 자동화. 회귀: `scripts/tests/test_bac.py`(분류 8 + 프로버 4).

## versiondiff.py — engine5 n-day (버전 diff)

파이프라인은 최신버전만 본다. 유지보수자가 **조용히**(체인지로그 "minor fixes") 보안수정을 넣으면 이전 모든 버전이 알려진 n-day가 된다. N vs N-1 diff로 그 무언(silent) 수정을 잡는다:
- **인가 가드 추가**(`current_user_can`/`check_admin_referer`/`wp_verify_nonce`/`is_user_logged_in`/`post_password_required`) → 이전버전엔 없던 검사 = 이전버전 broken access control.
- **정제/이스케이프 추가**(`echo $x`→`echo esc_html($x)`, `->prepare` 등) → 이전버전 XSS/SQLi.
- **위험 sink 제거**(rce/sqli/lfi/deserialize/ssrf/upload 등 **고위험 클래스만** — echo/print/header 템플릿 잡음 제외) → 패치된 버그.
- 악용 증명 아님. **정확한 함수+버전**을 수동리뷰/동적PoC에 조준시키는 리드. `diff_trees()`는 순수/오프라인(회귀 `scripts/tests/test_versiondiff.py` 6종). 실사용: `python scripts/version_diff.py <slug> [--prev X] [--category missing_authz|injection|removed_sink]`.
- 실증(akismet 5.6→5.7): `check_for_spam_button`에 `current_user_can('moderate_comments')` 무언 추가 탐지 = ≤5.6 미인증 후보 리드.

## 기록 (§5)
- 오탐: `kb.mark_manual_fp(target, file, line, reason)` — 이유 필수.
- 확정: engine3 동적 → `kb.apply_dynamic(entry_id, ...)` 로 `Confirmed` 승격.
- **⛔⛔ 엔진이 이미 올린 행을 확정할 땐 `kb.record()` 가 아니라 `kb.promote(vf)` 를 쓴다 (2026-08-05 신설).**
  레코드 id 가 `sha256(plugin|version|file|line|vuln_class|**sink**)` 라서 **sink 문자열이 키의 일부**다.
  엔진은 *본 것*을 쓰고(`"direct SQL write"`) 사람은 *뜻하는 것*을 쓴다(`"$wpdb->query (TRUNCATE)"`) —
  **같은 결함, 같은 줄, 다른 id.** 그래서 `record()` 는 승격이 아니라 **두 번째 레코드를 추가**하고,
  라운드는 "확정 1건 + 같은 줄의 고아 후보 1건" 으로 끝난다.
  그 고아를 닫다가 **2026-08-04b 에 확정 레코드를 통째로 날렸다**(`mark_manual_fp` 는 `target+file+line`
  으로 매칭한다 → 둘 다 이동). 게이트는 그 위에 **`GATE: PASS`, 확정 0건**을 찍었다.
  - `kb.promote(vf)` 는 **그 엔진 행을 제자리에서 확정으로 올린다** — id·`first_seen`·history 를 유지하고
    `promoted_from` 에 어느 축이 올렸는지 남긴다. 레코드는 **하나뿐**이므로 닫을 고아가 없다.
  - 엔진 행이 없으면(사람이 그냥 읽다 찾은 건) 자동으로 `record()` 로 떨어지고 `action="recorded"` 를
    돌려준다 — **버리지 않는다.**
  - 같은 줄의 **다른** 후보는 자동으로 닫지 않고 `siblings` 로 돌려준다. 한 줄이 SQLi 이면서 XSS 일 수
    있으므로, 게이트를 초록으로 만들자고 자동으로 닫으면 **진짜 두 번째 결함을 숨기게 된다.**
  - `mark_manual_fp()` 가 확정건 강등을 거부하는 것은 **백스톱**이다. 진짜 예방은 중복을 안 만드는 것.
  - `coverage_reconcile.py` 가 라운드 마감 때 "확정건과 같은 file:line 에 별도 레코드" 를 **경고**한다
    (FAIL 은 아니다 — 다른 클래스면 정상일 수 있다).
  - 회귀 테스트: `python scripts/tests/test_kb.py` (중복 미생성 + 엔진 행 없을 때 그래도 기록).
- 리포트: `platforms/<platform>/reports/<slug>_<ver>.md` + 라운드 triage `platforms/<platform>/reports/_triage_<date>_bulkN.md`.
- **커버리지 정직 표기**: T1/T2 정독 대상을 명시하고, `guard_sweep` 만 돌린 후보-0 대상과 (있다면) `NOT COVERED` 초과분을 **구분해서** 적는다.

## Round Summary 필수 항목
```
Targets / T1(전체정독 8) / T2(흐름슬라이스 12) / 후보0(스윕만) / NOT COVERED / Candidates / Confirmed / Manual-FP / precision-suppressed
  ※ 이 줄과 아래 스윕·축 줄은 `python scripts/coverage_reconcile.py --slugs-file <파일>` 이
     '--- 라운드 요약에 그대로 옮길 줄 (기계 생성) ---' 아래에 찍어준다. 손으로 세지 말 것.
T1 정독 플러그인: <list>
T2 슬라이스 플러그인: <list>
후보0(guard_sweep 만): <count>  ·  NOT COVERED(초과분, 있으면 미독으로 표기): <count/list>
고위험 클래스 커버리지(§H): SSRF / XSS / SQLi / RCE / upload — 각 한 줄 (후보 수 + 어디까지 봤는지)
VDP 자격 스윕(§H-7c): **게이트가 생성한다** — `coverage_reconcile.py` 가 `진입점 스윕(§H-7c): 완주 N/N, ...` 줄을 찍으니 그대로 옮긴다
에스컬레이션 패스(§I): 확정건마다 한 줄 — 올랐으면 무엇으로 얼마나, 안 올랐으면 무엇을 시도해서 안 됐는지
VDP-submittable: <list or 0, with reason>
CVE due-diligence: <existing CVE / none>
```
