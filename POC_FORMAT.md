# PoC 패키지 양식 (공유 규약)

확정 취약점을 정리하는 **공용 양식**이다. 협업자 둘 다 이 문서를 따라 **같은 폴더 구조·같은 파일 양식**으로 만든다.

> **중요:** PoC **실물 파일**(작동하는 0-day)은 `poc/`가 `.gitignore`라 **GitHub에 안 올라간다**(로컬 전용). 하지만 **이 양식 문서(`POC_FORMAT.md`)와 빈 골격(`templates/poc/`)은 공유된다.** 즉 결과물은 각자 로컬에만, 만드는 방식과 견본은 공통.
>
> **새 환경에서 시작한다면 이 한 줄이면 된다:** `cp -r templates/poc "poc/wp_<slug>_<ver>_<vulntype>"` (§4).

---

## 1. 폴더 구조

확정 취약점 하나당 `poc/` 안에 폴더 하나. 그 안에 **정확히 4개 파일**.

> **취약점당 1폴더 — 같은 플러그인에서 여러 건이 나와도 각각 별도 폴더로 분리한다.** 서로 다른 CWE·엔드포인트·제출단위이기 때문(예: webpushr 4.39.0 → `..._contributor-stored-xss/` + `..._subscriber-missing-authorization/` 2개). helper/VERIFY 인프라가 겹쳐도 분리한다. 각 `submit.md` 상단에서 "이 플러그인의 다른 건은 별도 접수"로 교차 안내한다.

```
poc/
└─ wp_<slug>_<version>_<vulntype>/     # 예: wp_buddypress-media_4.7.11_authenticated-idor-activity-privacy
   ├─ submit.md    # 제출용 리포트 (Patchstack/WPScan)
   ├─ poc.py       # 자동 익스플로잇 스크립트
   ├─ VERIFY.md    # 직접 확인 가이드 (우리 내부용)
   └─ helper.php   # 확인용 버튼 페이지 (mu-plugin)
```

**폴더명 규칙:** `wp_<slug>_<version>_<vulntype>`
- `<slug>` = wordpress.org 플러그인 슬러그 (예: `buddypress-media`)
- `<version>` = 검증한 버전 (예: `4.7.11`)
- `<vulntype>` = 케밥표기 취약점 요약 (예: `unauth-sqli`, `authenticated-idor-activity-privacy`, `account-takeover`)

## 2. 언어 규칙
| 파일 | 언어 | 이유 |
|---|---|---|
| **VERIFY.md** | **한글** | 우리 내부용 |
| **helper.php** (주석/화면) | **한글** | 우리 내부용 |
| **submit.md** | **영문 본문 + 한글(KO) 병기** | Patchstack/WPScan 제출용(영문 표준) |
| **poc.py** (코드/주석) | **영문** | 코드 |

> ⚠ **PoC 폴더를 만들기 전에 이 문서를 처음부터 다시 읽어라 (2026-07-26 R55, 사용자 지적).**
> R55 에서 이 문서를 안 열고 기억으로 써서 4개 파일 중 3개를 규격 이탈시켰다(이전 출력에 앵커링해 오류 복제).
>
> **⛔ 사용자 지시 (2026-07-26): PoC 를 만들 땐 무조건 이 md 를 참고해서 양식을 만든다.** 예외 없음.
> 새 PoC 폴더를 만들기 전 체크리스트:
> 1. §2 언어 규칙 표
> 2. §3-1 VERIFY 9단계 고정 구조(한글)
> 3. §3-2 helper 버튼 페이지 규격(`?rt_<slug>_verify=1`, 상태 🟢/🔴 + ①공격/②확인/리셋)
> 4. §3-3 submit 섹션 순서(A=PATCHSTACK, B=WPSCAN, C=WORDFENCE) 및 **드롭다운 enum**(특히 `Missing Authorization` 은 Patchstack 에 없음)
> 5. §4 의 `templates/poc/` 를 **복사해서 시작**(기억으로 새로 쓰지 말 것)
>
> **⚠ 미수정 상태로 남아 있는 폴더 (2026-07-26 기준, 사용자가 "일단 넘어가고" 지시):** 아래 두 개는 위
> 항목들을 위반한 채 남아 있다. **이 상태로 제출하지 말 것.** 제출 전 반드시 규격대로 재작성한다.
> - `poc/wp_responsive-addons-for-elementor_2.2.2_unauth-unpublished-product-disclosure/`
> - `poc/wp_wp-ecommerce-paypal_2.0.5_unauth-price-manipulation/`
>   (둘 다: VERIFY.md 가 영문 자유서술, submit.md 가 A=WPSCAN 순서 + `## 0. Shared facts` 누락,
>    helper.php 가 버튼 페이지가 아님. 미인증 취약점이므로 재작성 시 helper 버튼은
>    `fetch(..., {credentials:'omit'})` 형태여야 한다.)

## 3. 각 파일 양식

### 3-1. VERIFY.md — "직접 확인 가이드" (한글, 아래 9단계 고정)
1. `# 직접 확인 가이드 — <이름> (로컬 전용)` + "남의 사이트 금지" 경고 한 줄
2. `## 이게 무슨 취약점인가요? (한 줄)` — 비전문가도 아는 말로
3. `## 어떻게 증명하나요? (핵심 아이디어)` — 무엇을 보면 "터졌다"인지
4. `## 준비 상태` + `### 재실습 준비` — **처음부터 셋업하는 명령** (아래 `## 정리`로 내린 걸 되돌리는 형태). 헬퍼 mu-plugin은 `base64` 또는 `docker cp`로 주입
5. `## 방법 A — 버튼 눌러 확인 (제일 쉬움, 추천 ⭐)` — 헬퍼 버튼 페이지(`?rt_<slug>_verify=1`)로 클릭 실습
6. `## 방법 B — 명령어로 직접` — `poc.py` / `curl`
7. `## 📄 어느 코드에서 터지나요? (취약 지점)` — `파일:줄`과 함께 **문 여는 곳 / 유일한 자물쇠 / 대상 고르는 곳 / 실제 터지는 곳** 번호매김
8. `## 정리 (확인 다 끝난 뒤)` — **제거·원복 명령** (헬퍼 삭제, 테스트 데이터 삭제, 원래 플러그인 재활성)
9. `## 기대 결과 요약` 표 + `## 한 줄 결론`

### 3-2. helper.php — 확인용 버튼 페이지 (mu-plugin, 한글)
- 관리자만 여는 페이지: `?rt_<slug>_verify=1` (열면 시나리오 자동 시드)
- 상태 표시(🟢 안전 / 🔴 탈취됨) + 버튼: **① 공격 실행 / ② 결과 확인(새로고침) / 리셋**
- **비인증** 취약점: 버튼 JS가 브라우저에서 `fetch(..., {credentials:'omit'})`로 직접 공격
  - **⛔ 예외 하나 — `Host` 등 금지 헤더를 바꿔야 트리거되는 취약점은 브라우저로 재현 못 한다 (2026-07-30, `hide-my-wp` SSRF 실측).**
    `fetch` 는 `Host`·`Referer`·`Cookie` 같은 forbidden header 를 **조용히 무시**하므로 버튼이 아무 일도 안 하는 것처럼 보인다.
    그 경우만 서버측 `wp_remote_*` + **`cookies => array()`**(쿠키 0개 = 여전히 미인증)로 공격하고,
    **왜 규격에서 벗어났는지 helper 주석과 VERIFY.md 방법 A 에 같이 적는다**(조용한 방법 전환 금지).
- **인증** 취약점: 버튼이 서버측 `wp_remote_*`로 공격자 로그인→세션 nonce→익스플로잇 수행
  - ⚠ 컨테이너 내부 루프백은 **`http://host.docker.internal:8080`** 사용(포트매핑 `8080:80`이라 `localhost:8080`은 컨테이너 안에서 안 닿음)
  - **⚠ 세션 쿠키는 `AUTH_COOKIE` 와 `LOGGED_IN_COOKIE` 를 둘 다 실어야 한다 (2026-07-31 실측, 버튼을 눌러서 발견).**
    `admin-ajax.php` 는 **LOGGED_IN 쿠키만으로** 인증되지만 `/wp-admin/*.php` 는 `auth_redirect()` 가
    **AUTH 쿠키**(`'auth'` scheme)를 본다. LOGGED_IN 만 실으면 관리화면이 `wp-login.php` 로 302 하고,
    `wp_remote_get` 이 그 리다이렉트(= `siteurl` 인 `http://localhost:8080`, 컨테이너 안에서 안 닿음)를
    따라가다 **`cURL error 7`** 로 죽는다. 증상은 **"nonce 를 못 얻음 → 모든 공격이 Invalid Nonce → 상태 🟢"**
    라서 **취약점이 재현 안 되는 것처럼 보인다**(§3-2 의 "시드 매번 실행"·HPOS 버그와 증상이 똑같다).
    ```php
    $exp = time() + 3600;
    $cookie = AUTH_COOKIE . '=' . wp_generate_auth_cookie( $id, $exp, 'auth' )
        . '; ' . LOGGED_IN_COOKIE . '=' . wp_generate_auth_cookie( $id, $exp, 'logged_in' );
    ```
  - **⚠ WP HTTP API 에 `Host` 헤더를 넘기지 말 것 (같은 날 같은 건에서 확인).** 위 증상을 고치려고
    `'headers' => array('Host' => 'localhost:8080')` 을 붙였더니 Requests 가 **그 값으로 접속을 시도해**
    `cURL error 7: Failed to connect to localhost port 8080` 이 났다. curl 의 `-H 'Host: ...'` 와 동작이
    다르다 — 랩 안에서는 그냥 `host.docker.internal:8080` 으로 붙인다.
- 파일명 관례: mu-plugin은 `rt_<slug>_verify_helper.php`
- **⚠ 시드는 "최초 1회"여야 한다 — 매 로드마다 시드하면 🔴 가 절대 안 뜬다 (2026-07-27 실측 버그).**
  헬퍼는 페이지를 열 때 시나리오를 자동 시드하는데, 그 시드가 `update_option()` 을 **무조건** 부르면
  "② 결과 확인(새로고침)" 순간 **공격이 지운/바꾼 상태가 되살아나** 언제나 🟢 로 보인다. 즉 PoC 가
  조용히 무력화된다. 해결: `rt_<slug>_seeded` 같은 **플래그 옵션**을 두고 최초 1회만 시드하며,
  복원은 **리셋 버튼만**(`seed($force=true)`) 하도록 한다.
  (blockonomics 건에서 실제로 이 버그를 냈고, **헬퍼를 실제로 클릭해 보고서야** 드러났다 —
  아래 §5 "모든 흐름을 실제로 돌린다"가 형식적 절차가 아닌 이유다.)
- **⚠ WooCommerce 주문을 다루는 헬퍼는 `init` 이 아니라 `wp_loaded` 에 건다 (2026-07-27 실측, 버튼을 실제로 눌러서 발견).**
  WooCommerce 10.x 의 **HPOS** 주문 데이터스토어는 `init` 이 끝난 뒤에야 준비된다. `add_action('init', ..., 5)`
  안에서 `wc_get_order($id)` 를 부르면 **주문이 실제로 존재하는데도 `false`** 가 돌아와, 공격이 성공했는데도
  상태표가 **언제나 🟢** 로 보인다(= §3-2 위의 "시드 매번 실행" 버그와 증상이 똑같다). 같은 이유로 시드에서
  `wc_create_order()` 는 되는데 다음 로드의 조회만 실패해 더 헷갈린다. **`wp_loaded`(priority 5)로 옮기면 해결된다.**
  - **⚠ 주문뿐 아니라 "무엇이 등록돼 있는지 세는" 헬퍼도 같다 (2026-07-31 실측, contextual-related-posts).**
    WooCommerce 는 `product_visibility`·`product_type` 을 **`init` 안에서** 등록한다. 그래서 헬퍼가
    `init`(5) 에서 `get_taxonomies()` 로 공격 전 스냅샷을 찍으면 **그 둘이 아직 없어서** "public=false
    택소노미 2개"로 나온다 — 실제로 첫 실행에서 `nav_menu`·`wp_theme` 만 잡혔고, `wp_loaded` 로 옮기니
    4개가 다 나왔다. 증상이 "터졌는데 안 터진 것처럼"이 아니라 **"임팩트가 실제보다 작아 보임"** 이라
    더 조용하다. ⇒ **환경을 인벤토리하는 코드는 `wp_loaded` 이후에 돌린다.**
  제3자 API 를 건드리지 않으려고 헬퍼에 차단 필터를 걸 때 **조건 없이 전부 막으면**, 인증 취약점 헬퍼가
  §3-2 규격대로 서버측에서 `wp_remote_post` 로 로그인/공격을 수행하는 트래픽까지 막혀 **공격 자체가 안 돈다**
  ("쿠키 없음 — 실패"). `wp_parse_url($url, PHP_URL_HOST)` 가 `host.docker.internal`/`localhost`/`127.0.0.1`
  이면 `return $preempt;` 로 통과시키고, **랩 밖으로 나가는 것만** 막는다.
- **⚠ HPOS 에서는 `wp wc order get` 도 `wp post meta get` 도 못 쓴다 (2026-07-27 실측).** 이 랩의 wp-cli 에는
  `wc order` 서브커맨드 자체가 없고(`wp wc` 목록에 `order_note` 는 있어도 `order` 는 없다), 주문 메타는
  post meta 가 아니라 조용히 빈 값이 나온다. VERIFY/submit 에 검증 명령을 적을 땐 **CRUD 계층**을 쓴다:
  `wp eval '$o=wc_get_order(<id>); echo $o->get_status()." / ".$o->get_meta("<key>");'`
  **적기 전에 그 명령을 실제로 실행해 볼 것** — 리뷰어가 첫 줄에서 막히면 리포트 신뢰도가 통째로 깎인다.
- **테스트는 "눈에 보이게" 만든다 (2026-07-23 피드백).** XSS PoC 페이로드는 조용한 표식(`<script>MARKER</script>`)이 아니라 **`<script>alert(document.domain)</script>` 처럼 로드 시 팝업이 뜨는 것**을 쓴다 — 확인하는 사람이 성공을 즉시 시각적으로 안다. (helper 뿐 아니라 poc.py 도 같은 페이로드로 통일; poc.py 는 그 문자열이 응답에 미이스케이프로 있는지로 판정.) 저장형 XSS 는 "① 심기 버튼을 다시 누르면 페이로드가 덮어써짐"을 헬퍼 안내문에 명시. XSS 외 취약점도 상태표(🟢/🔴)로 결과를 한눈에 보이게.

### 3-3. submit.md — "Submission Pack" (Patchstack + WPScan + Wordfence 제출양식)

**⭐ 2026-08-05 간소화 (사용자 지시).** 이 파일은 **제출 폼에 그대로 옮겨 담는 것**만 담는다.
분석·근거·한계는 `VERIFY.md` 와 KB 레코드에 이미 있으므로 여기 두 번 쓰지 않는다.

**구조 (고정):**
1. 제목 `# Submission Pack — <plugin> ≤ <ver> · <요약>`
2. **`## 제출처`** — **한국어**. 표 하나(플러그인 / **설치 수** / 영향 버전 / 권한 / **CVSS 벡터+점수**)
   + **Patchstack·Wordfence 가 왜 안 되는지 각각 한 단락**. `python scripts/venue.py` 출력을 옮겨 쓴다
   (§3-5). 게이트가 **여러 개** 걸리면 **전부** 적는다 — 하나만 적으면 "설치수만 늘면 되나"로 오독된다.
3. `# A. PATCHSTACK` → `# B. WPSCAN` → `# C. WORDFENCE` — **순서 고정, 셋 다 항상 완전히 채운다.**
   venue 판정이 어떻든 비우지 않는다(사용자가 제출처를 직접 고른다). **"접수 불가라 채워만 둔다" 같은
   안내문은 붙이지 않는다** — 그 판단은 이미 §제출처에 있다.

**⛔ 넣지 않는 것 (2026-08-05 제거):**
- `## 0. Shared facts` · `0-1. Root cause` · `0-2. Honest impact bounds` — **VERIFY.md 에 있다**
- `A′/B′/C′` **한국어 전용 섹션** — 아래 방식으로 대체
- **Checkboxes** 칸 — 제출자가 직접 체크한다
- **Video Demonstration 촬영 가이드** — 영상이 필요하면 그때 요청받아 따로 만든다
  (Wordfence 폼에서 영상이 **필수 첨부**라는 사실 자체는 아래 ⑦에 남겨 둔다)
- 템플릿이 나에게 주는 지시문(`아래 세 섹션은 …` 류)이 결과물에 남지 않게 할 것

**한국어는 별도 섹션이 아니라 필드 바로 밑에 붙인다.** 번역이 필요한 **서술형 필드**
(`Vulnerability description` · `How to reproduce` · `Additional information` · WPScan `Description` ·
Wordfence `Environment`)의 코드블록 **직후**에 `> **한국어**: …` 인용구로 단다.
`Component slug`·`Prefix`·`CWE` 처럼 그대로 옮기는 짧은 값에는 붙이지 않는다.

**⭐ Patchstack Markdown 서식 (2026-08-24 사용자 지시).**
Patchstack 은 다음 세 필드에 **Markdown 을 렌더**한다: `Vulnerability description` · `How to reproduce` ·
`Additional information`. 공식 안내: *"Markdown is supported. End a line with two or more spaces for a
line-break, or soft-return."* 따라서 이 세 필드의 값을 쓸 때 아래 규칙을 지킨다:
- **단계 번호에 `#` 를 쓰지 않는다** — `# 1.` 은 H1 헤딩으로 렌더된다. **`**1.**`** bold 로 매긴다.
- **curl · `<form>` · `<script>` · diff 등 코드/페이로드는 반드시 4-space 들여쓰기 코드블록**에 넣는다.
  안 넣으면 `<tag>` 가 HTML 로 해석되고 특수문자가 깨진다. (**backtick-fence 는 submit.md 의 폼필드 구분자와
  충돌하므로 4-space 들여쓰기만 쓴다.**)
- **함수·파일명·경로는 `` `inline code` ``** 로 감싼다.
- **CWE·CVSS·라벨은 `**bold**`** 로 강조한다.
- **줄바꿈은 빈 줄**(문단 구분) 또는 **줄 끝 공백 2개**(soft-return)로 한다.
- ⛔ **WPScan·Wordfence 필드는 Markdown 지원 여부 미확인** — 그쪽은 기존 plain-text 형식을 유지한다.
  (`check_poc.py` 가 How to reproduce 에 `# N.` 스타일 헤더가 남아 있으면 WARN 을 낸다.)

3-1. `# A. PATCHSTACK` — **폼 필드별 코드블록**: Component type · Affected component · Component slug · Component link · Prefix(dropdown) · Affected version(s) · Pre-requisite(권한 dropdown) · OWASP class · OWASP type · Vulnerability description(1–2문장) · How to reproduce(전제조건+단계+랩검증 — ⚠ **실제 curl HTTP 요청으로 쓴다**: Patchstack 은 원격 공격자 시점 HTTP PoC 를 요구하고 WP-CLI 전용 절차는 반려한다(아래 (f)·①-O.5). 서술형 단계 대신 baseline curl → attack curl → 판정을, 반사형 XSS 면 실행 전달용 자동 제출 `<form>`+`<script>` 도 함께 넣는다. 골격은 `templates/poc/submit.md` 참조) · Additional information(근본원인 file:line/가드/sink/CWE/CVSS/fix)
   - **patchstack.com/database/report 실제 드롭다운 값 (2026-07-24 폼 직접 열어 DOM 에서 추출 — OWASP 표준 명칭을 상상해서 쓰지 말 것):**
     - **OWASP 2021: Vulnerability class** (10개, `A01:2021 – …` 형식 **아님**): `A1: Broken Access Control · A2: Cryptographic Failures · A3: Injection · A4: Insecure Design · A5: Security Misconfiguration · A6: Vulnerable and Outdated Components · A7: Identification and Authentication Failures · A8: Software and Data Integrity Failures · A9: Security Logging and Monitoring Failures · A10: Server-Side Request Forgery (SSRF)`
     - **OWASP 2021: Vulnerability type** (42개): `SQL Injection · Cross Site Scripting (XSS) · Remote File Inclusion · Local File Inclusion · Session Hijacking · Cross Site Request Forgery (CSRF) · Open Redirection · Bypass Vulnerability · Multiple Vulnerabilities · Unknown · Arbitrary File Download · Sensitive Data Exposure · Arbitrary Code Execution · Arbitrary File Upload · Server Side Request Forgery (SSRF) · Full Path Disclosure (FPD) · Directory Traversal · Denial of Service Attack · Direct static code injection · CRLF Injection · PHP Object Injection · XML External Entity (XXE) · Insecure Direct Object References (IDOR) · Remote Code Execution (RCE) · Unvalidated Redirects and Forwards · Privilege Escalation · CSV Injection · Deserialization of untrusted data · Other Vulnerability Type · Broken Authentication · Arbitrary File Deletion · Content Spoofing · Clickjacking · Enumeration · Arbitrary Content Deletion · Cross-Frame Scripting (XFS) · Content Injection · Backdoor · Settings Change · Broken Access Control · Path Traversal · Race Condition`
     - ⚠ **`Missing Authorization` 은 목록에 없다** (2026-07-24 사용자 지적으로 발견 — 그 전까지 여러 submit.md 에 잘못 적혀 있었다). 미인가 계열 매핑: 일반 미인가 → **`Broken Access Control`**, 객체ID 조작 → `Insecure Direct Object References (IDOR)`, 옵션/설정 변경 → **`Settings Change`**, 콘텐츠 삭제 → **`Arbitrary Content Deletion`**, 권한 획득 → `Privilege Escalation`, 인증 우회 → `Broken Authentication` / `Bypass Vulnerability`.
       - ⛔ **위 매핑을 폼값의 유일한 출처로 써라. §3-3 의 바운티 규정 문구(예 "Arbitrary settings change")는 *수용 기준 설명*이지 드롭다운 라벨이 아니다** (2026-08-18 실수: 규정 문구를 폼값으로 넣어 "Arbitrary settings change" 로 제출하려다 사용자가 지적 — 실제 라벨은 위 목록의 `Settings Change`). 옵션 *삭제*도 유의미한 사이트 임팩트가 실증되면 `Settings Change`(또는 전체다운이면 `Denial of Service Attack`).
     - ⚠ **Patchstack 라이브 폼에는 수동 `Vulnerability title` 입력란이 없다** (2026-08-18 사용자가 폼에서 확인). 제목은 `컴포넌트 + 버전 + 타입`으로 **자동 생성**된다. 위 필드 목록의 "Vulnerability title" 은 낡은 항목이므로, Patchstack 절에 title 을 **폼 필드로 넣지 말 것**(WPScan/Wordfence 는 title 필드가 있어 유지). submit.md 에는 참고 문자열을 주석으로만 남긴다.
     - 두 드롭다운은 **검색창이 달린 커스텀 Vue 컴포넌트**라 `<select>` 가 아니다. 값을 다시 확인할 땐 `preview_start` → `read_page` 로 `[role="option"]` 을 읽으면 된다(앞 10개가 class, 나머지가 type).
3-2. `# B. WPSCAN` — 폼 필드별: Title · Vulnerability type · Affected plugin(s) · Affected theme(s)(플러그인이면 비움) · Min Required Access · Published date · Description · PoC(cURL) · Reference URLs
   - **wpscan.com/submit 실제 드롭다운 값 (2026-07-24 폼 직접 확인 — 임의 라벨 쓰지 말고 이 enum 그대로):**
     - **Vulnerability type\***: `AUTHBYPASS · BYPASS · CSRF · FPD · LFI · MULTI · RCE · REDIRECT · RFI · SQLI · SSRF · UNKNOWN · UPLOAD · XSS · XXE · DOS · PRIVESC · OBJECT INJECTION · BACKDOOR · TRAVERSAL · INJECTION · SENSITIVE DATA DISCLOSURE · IDOR · ACCESS CONTROLS · INSUFFICIENT CRYPTOGRAPHY · FILE DELETION · CROSS FRAME SCRIPTING · CSV INJECTION · CONTENT INJECTION · FILE DOWNLOAD · RACE CONDITION · COMMAND INJECTION · NO AUTHORISATION · INCORRECT AUTHORISATION · TAB NABBING · CACHE POISONING · SPOOFING` (매핑: stored/reflected XSS→`XSS`, 미인가(nonce·cap 둘 다 없음)→`NO AUTHORISATION`, 인가검사 오류→`INCORRECT AUTHORISATION`, 경로순회→`TRAVERSAL`, 미인증 우회→`AUTHBYPASS`).
     - **Min Required Access\***: `Unauthenticated · Subscriber · Contributor · Author · Editor · Admin · Custom` (Patchstack과 달리 **Contributor·Author 있음** → Contributor XSS 는 여기로).
     - 폼엔 별도 "Affected version" 칸이 없다 → 버전은 Title/Description 에 적는다. XSS는 `unfiltered_html` 없이도 터져야 유효(WPScan test-bench 가 그 cap 을 끈다).
3-3. `# C. WORDFENCE` — 폼 필드별: Type of Software · **Software Name · Software Slug · Affected Version(s)** · Description of Vulnerability · Vulnerability Type(dropdown) · Impact Statement(**200자 제한**) · CWE(검색형) · Authentication Level Required(dropdown) · References to Affected Code · References · Contributing Researchers · Proof of Concept(타입 dropdown + 본문) · **Environment / configuration(필수)**
   - ⚠ Wordfence 폼에는 **Video Demonstration 이 필수 첨부**로 있다. 다만 **submit.md 에는 넣지 않는다** — 영상이 실제로 필요해지면 그때 요청받아 따로 만든다(사용자 지시 2026-08-05).
     촬영 규격은 아래 🎥 절에 남겨 두었다. · CVE requested from another CNA?(Y/N) · Reported to another vendor?(Y/N)

   - **wordfence.com/threat-intel/vulnerabilities/submit 실제 폼 값 (2026-07-29 사용자가 폼 DOM 을 그대로 제공 — 임의 라벨 쓰지 말 것):**
     - **Type of Software** (radio): `WordPress Core · WordPress Plugin · WordPress Theme`
     - **Vulnerability Type** (그룹형 단일선택. Patchstack/WPScan 과 달리 **임팩트 축(C/I/A)이 라벨에 박혀 있다** — 임팩트를 먼저 정하고 고른다):
       - *Authentication & Authorization*: `Account Takeover (Admin)` · `Account Takeover (Limited/User)` · `Authentication Bypass (Admin)` · `Authentication Bypass (Non-Admin)` · `Insecure Direct Object Reference (IDOR) with Availability Impact` · `… with Confidentiality Impact` · `… with Integrity Impact` · `Missing Authorization with Availability Impact` · `Missing Authorization with Confidentiality Impact` · `Missing Authorization with Integrity Impact` · `Privilege Escalation (Admin)` · `Privilege Escalation (Non-Admin)`
       - *Business Logic & Financial Abuse*: `Business Logic Abuse (Non-Payment)` · `Payment / Checkout Manipulation`
       - *Content & Configuration Manipulation*: `Arbitrary Content Deletion` · `Arbitrary Content Modification` · `Plugin / Theme Installation or Activation` · `Settings / Configuration Changes`
       - *Cross-Site Vulnerabilities*: `Cross-Site Request Forgery (CSRF) with Availability Impact` · `… with Confidentiality Impact` · `… with Integrity Impact` · `Reflected Cross-Site Scripting (XSS)` · `Stored Cross-Site Scripting (XSS)`
       - *Data Exposure & Information Disclosure*: `Content Disclosure (Private Content)` · `Credential / Secret Disclosure` · `General Information Disclosure` · `Unauthorized Data Access (PII / User Data)`
       - *File System Access*: `Arbitrary File Deletion (Non-PHP)` · `Arbitrary File Deletion (PHP Included)` · `Arbitrary File Read / Download (Non-PHP)` · `Arbitrary File Read / Download (PHP Included)` · `Arbitrary File Upload (Leading to RCE)` · `Arbitrary File Write / Overwrite (Non-PHP)` · `Arbitrary File Write / Overwrite (PHP Included)` · `Directory Traversal` · `Limited File Upload (Non-RCE Impact)`
       - *Injection & Code Execution*: `Arbitrary Shortcode Execution` · `IP Spoofing` · `Local File Inclusion (LFI) - Arbitrary` · `Local File Inclusion (LFI) - PHP Files Only` · `PHP Object Injection` · `Remote Code Execution / Code Injection` · `Remote File Inclusion (RFI)` · `SQL Injection (Full Access - DB Read/Write)` · `SQL Injection (Standard DB Read)`
       - *Malicious Developer Behavior*: `Intentional Backdoors Accessible by Threat Actors`
       - *Server & Network Abuse*: `Denial of Service (DoS)` · `Open Redirect / Phishing` · `Server-Side Request Forgery (SSRF)`
     - **Authentication Level Required**: `administrator · editor · author · contributor · shop_manager · subscriber · custom · none`(=Unauthenticated)
     - **Proof of Concept** 타입: `script:php · script:python · script:javascript · script:html · url · text`
     - **Impact Statement 는 200자 하드리밋**이고 예시가 "Unauthenticated users can upload image files." 다 → **한 문장·주어(권한)+동작**으로 쓴다.
     - **References to Affected Code** 는 공개 저장소의 해당 코드 URL(= `plugins.trac.wordpress.org/browser/<slug>/tags/<ver>/<file>#L<line>`).
     - ⚠ **폼은 Vue 라 필드가 조건부로 렌더된다 — 처음 열었을 때 안 보인다고 "없다"고 단정하지 말 것.**
       `Type of Software` 를 고르면 그제서야 **`Software Name` · `Software Slug` · `Affected Version(s)`**
       (셋 다 필수)가 나타난다. (2026-07-29: 내가 첫 DOM 만 보고 "영상 칸이 없다"고 사용자에게 잘못
       단언했다가 정정당했다. **조건부 렌더 폼은 항목을 실제로 선택해 보고 나서 목록을 확정한다.**)
   - **🎥 Video Demonstration — Wordfence 전용 필수 첨부. ⚠ 기본으로 만들지 않는다 (2026-08-05 사용자 지시): submit.md 에 촬영 가이드를 넣지 말고, 영상이 필요해지면 그때 요청받아 아래 규격대로 따로 만든다.**
     원문: *"Attach a video demonstrating the exploit. … deleted from our systems once triaged.
     Maximum file size: 250 MiB."* **파일 업로드는 이 영상 하나뿐이고, Proof of Concept 는 파일 첨부가
     아니라 폼에 붙여넣는 텍스트다**(타입 `script:python` 등을 고르면 코드 입력칸이 열린다).
     - **⭐ PoC 본문 서식 (사용자 지시 2026-09-16, 2026-09-19 재확인·상시화):** 다른 폼 필드(버전·CWE·CVSS·권한 등)에서 이미 입력하는 정보를 PoC 에 중복하지 않는다. PoC 본문은 **두 파트만**: (1) `## Steps to Reproduce` — `**Prerequisites:**` + 번호 매긴 재현 순서(`**0.**` 셋업 ~ `**3.**` 판정, 각 단계에 4-space 들여쓰기 curl/명령어 + 기대 출력), (2) `## Automated PoC Script (poc.py)` — poc.py 전체 코드를 ```python 펜스로. poc.py docstring 에서도 CWE/CVSS/Access/Endpoint 메타데이터 블록은 빼고 한 줄 설명 + `LOCAL LAB ONLY` 경고만 남긴다.
       - ⛔ **이제 모든 Wordfence 제출건에 상시 적용한다 (2026-09-19).** `templates/poc/submit.md` 의 C.WORDFENCE `Proof of Concept` 칸이 이 두-파트 골격이고, `check_poc.py` 가 `## Steps to Reproduce` 누락 시 WARN 을 낸다. 새 PoC 는 raw poc.py 만 붙이지 말고 반드시 Steps 를 먼저 쓴다.
       - 캐노니컬 예시: `poc/wp_buddypress-xprofile-image-field_3.1.0_unauth-arbitrary-file-deletion/submit.md` 의 C절(Prerequisites → 0.셋업 → 1.baseline → 2.attack → 3.verify → Automated PoC Script).
       - **이 두-파트가 그대로 영상 대본이 된다** — 아래 필수 장면 8개를 Steps 의 각 단계에 매핑해 한 테이크로 녹화한다.
     - **필수 장면 8개** — 하나라도 빠지면 리뷰어가 재현을 못 하거나 주장이 증명되지 않는다:
       ① 대상 버전(`wp plugin list`) ② 공격자 계정이 **진짜 저권한**임(`manage_options`/`edit_posts` false)
       ③ **BEFORE 상태** ④ 기준선(없는 action → `400 / 0`) ⑤ **로그아웃 상태 거부**(= `nopriv` 아님)
       ⑥ **공격**(가드 없이 성공) ⑦ **대조군**(가짜 nonce·잘못된 값은 거절 — 이게 없으면 "그 가드가
       유일한 자물쇠"는 주장일 뿐이다) ⑧ **AFTER 상태를 ③과 똑같은 명령으로**.
     - ⚠ **상태 확인은 플러그인의 출력 경로를 타지 않는 방법으로 찍는다.** 출력 필터가 있는 플러그인은
       공격 전에도 화면에 "고쳐진" 값이 보여 before/after 가 똑같아진다(https-redirection 이 정확히 이
       경우다). **raw SQL 불리언 두 개**가 카메라에서 제일 명확하다 — 문자열을 쪼개 보여주는 것보다 낫다:
       `SELECT ID, post_content LIKE '%<before>%' AS a, post_content LIKE '%<after>%' AS b FROM wp_posts WHERE ID=<id>`
       → 공격 전 `1 / 0`, 공격 후 `0 / 1` 로 숫자가 뒤집히는 게 그대로 보인다.
     - 실무: 2~3분, 1080p, 터미널 폰트 16~18pt(3분이면 30~60MB 라 250MiB 는 여유). 나레이션 대신 각
       단계 앞에 `echo "=== [n] ... ==="` 헤더를 찍어 무음이어도 자체 설명이 되게 한다. Windows 는
       **Win+Shift+R(스니핑 도구)** 이 창 전환에 강해 브라우저+터미널 한 테이크에 적합하고,
       Win+Alt+R(Game Bar)은 **창 하나만** 찍으므로 터미널 단독일 때만 쓴다.
   - **🧪 Environment / configuration — 필수 서술형** (*"versions of PHP, WordPress, and MySQL;
     special plugin settings, etc."*). 우리 랩은 고정이라 매번 같은 값이 나오지만 **버전은 반드시 실측**한다:
     ```powershell
     docker exec rt_wordpress_wpcli wp core version --allow-root
     docker exec rt_wordpress_wp php -r "echo PHP_VERSION, PHP_EOL;"
     docker exec rt_wordpress_db mysql -uroot -proot_pw_change_me -N -e "SELECT VERSION();"
     docker exec rt_wordpress_wpcli wp plugin list --status=active --fields=name,version --allow-root
     ```
     (2026-07-29 실측 기준값: **WP 7.0.1 · PHP 8.3.32(Apache/2.4.68 Debian) · MySQL 8.0.46 ·
     Twenty Twenty-Five 1.5**. 버전은 랩을 다시 올리면 바뀔 수 있으니 그때그때 다시 읽는다.)
     - **"트리거에 필요한 설정"과 "내가 realism 때문에 켜 둔 설정"을 반드시 나눠 쓴다.** 안 나누면
       리뷰어가 후자를 전제조건으로 읽고 "특수 설정이 필요한 건"으로 격하한다. 반대로 진짜 전제조건을
       숨기면 재현 실패로 리젝된다. 둘 다 적는 것이 정답이다.
     - 플러그인이 **자기 상태를 실제와 다르게 보이게 만드는 경로**(출력 필터·캐시·transient)가 있으면
       그 사실과 우회 명령을 이 칸에 같이 적는다 — 리뷰어가 첫 확인에서 "안 바뀌었는데?" 로 막히면 끝이다.
   - **⛔ 이 절을 "관련 있어 보이는 것만" 요약한 것이 사고를 냈다 (2026-07-29, 같은 날 사용자 지적).**
     사용자가 In-Scope / Out-of-Scope / Common False Positive 전체 목록을 줬는데 내가 **그때 우리 건에
     걸린다고 판단한 줄만** 옮겨 적었다. 몇 시간 뒤 auxin-elements 미공개글 유출 건의 venue 를 정하면서
     Wordfence 를 추천했는데, 버린 줄 중에
     **`Private/Hidden/Draft/Pending/Password Protected Post Access` (Out-of-Scope)** 가 있었다 —
     그 건의 대표 임팩트 그 자체다. 사용자가 물어봐서야 드러났다.
     **규칙: venue 의 캐노니컬 목록은 요약하지 말고 원문 그대로 보존한다.** 지금 필요 없어 보이는 줄이
     다음 라운드의 판정 근거다. (§3-3 Patchstack accepted-type 원문을 그대로 박아 둔 것과 같은 이유.)
   - **✅ 2026-08-05: Wordfence 절(②③④)을 원문과 대조해 재작성했다 — 그 전까지는 내 전사본이었다.**
     출처: `https://www.wordfence.com/threat-intel/bug-bounty-program/terms-and-conditions/` §2 Bug
     Bounty Program Scope (브라우저로 읽었다 — WebFetch 는 이 페이지에서 빈 본문을 돌려준다).
     **바로 위 2026-07-29 사고와 똑같은 종류의 누락이 실제로 남아 있었다:**
     | 절 | 대조 결과 |
     |---|---|
     | ② In-Scope 19항목 + 전제문 | **일치** (2026-08-04 에 복원해 둔 것이 맞았다) |
     | ③ Out of Scope 15항목 | 항목은 일치하나 **전제문 누락**(영향 미미·야생 악용 가능성 낮음 포괄조항) + **DNS 리바인딩 괄호 누락**(`wp_safe_remote_*`/`wp_http_validate_url()`) |
     | ④ Common False Positive | **약 20항목 누락**, 원문의 **5개 범주 구조**도 없었음 |
     ⇒ 누락분에 **2FA 우회·안전한 파일형식 내 악성 콘텐츠·admin 급 XSS·적절히 안전한 토큰** 처럼
     **우리 축이 직접 만들어내는 모양**이 여럿 있었다. 즉 "요약하지 말라"는 규칙은 맞았고,
     **그 규칙을 스스로 어긴 자리가 남아 있었다.** 나머지 벤더 문서도 같은 의심을 할 것.
   - **⭐⭐ 캐노니컬 수용 타입 원문 — 사용자가 직접 준 것 (2026-07-30). 요약·의역 금지, 이게 원본이다.**

     **① PATCHSTACK — 출처 `https://patchstack.com/database/report` (2026-08-05 원문 대조).**
     ⛔ **그 전까지 우리가 저장한 것은 accepted types 12개뿐이었고, 페이지의 `WHAT WE REJECT` 절이
     통째로 빠져 있었다.** Wordfence 에서 겪은 것과 같은 누락이다.

     **⭐⭐ 수용 경로가 셋이다 — 우리는 ②번 하나만 알고 있었다.**
     원문: *"As of June 1, 2026, submitted reports must meet **at least one** of the criteria below."*
     ```
     1. Zero-day reports that meet every requirement in guideline 22.4 — latest stable version,
        default settings, working exploit, full site compromise as Unauthenticated, Subscriber,
        or Customer.
     2. One of the accepted vulnerability types listed below, with the listed conditions met.
     3. Reports targeting software included in the Patchstack mVDP scope, demonstrating measurable
        security impact. The contributor role remains in scope for mVDP submissions, though they
        may no longer receive XP.
     ```
     ⇒ **①번(제로데이) 경로는 타입 목록을 통과하지 않아도 된다.** 대신 조건이 훨씬 무겁다 —
     최신 안정판 · 기본 설정 · 동작하는 익스플로잇 · **full site compromise** · 권한은 미인증/구독자/고객.
     - 이것이 **read-SSRF 가 받아들여진 경로**다(사용자 확인 2026-08-05): 수용 타입 목록에 SSRF 는
       없지만, **화면으로 데이터를 읽어오는 SSRF 가 제로데이 요건을 채우면** ①번으로 성립한다.
       **blind SSRF 는 아래 REJECT 목록에 명시**돼 있다.

     **accepted vulnerability types (조건 포함 원문) — ②번 경로:**
     ```
     * SQL injection
     * Arbitrary file upload, deletion, or download — Must provide full control over the path and extension.
     * Remote / Arbitrary Code Execution
     * PHP Object Injection
     * Arbitrary settings change — Must involve WordPress options or settings with significant impact on the site.
     * Privilege escalation — Must lead to contributor access or higher.
     * Local file inclusion or remote file inclusion — Must provide full control over the path and extension.
     * Broken access control — Must result in access to significant or sensitive objects — e.g. API keys or secrets (with demonstrated impact), password hashes, or backup / SQL files.
     * IDOR — Must lead to significant security impact. PII leakage alone, or interactions with attachments, tickets, events, orders, or appointments, are only processed for software in the mVDP scope.
     * CSRF — Must result in one of the accepted write-related actions listed above.
     * Cross-Site Scripting (XSS) — Accepted only as site-wide stored XSS or reflected XSS with JavaScript execution. Contributor-level stored XSS, HTML-only injection, and reflected XSS that involves nonces are out of scope.
     * Denial of Service (DoS) — Must crash or deface the entire site, be demonstrable on any environment, and not depend on excessive user input volume or expected functionality.
     ```
     ⚠ **DoS 가 조건부로 수용 목록에 있다** — 지금까지 우리는 "DoS 는 전 벤더 제외"로 알고 있었는데
     Patchstack 은 **"사이트 전체를 크래시/디페이스 + 어떤 환경에서든 재현 + 과도한 입력량에 의존하지 않음"**
     이면 받는다. Wordfence 는 여전히 `All DoS Vulnerabilities` 전면 제외다. **벤더별로 다르다.**

     **①-R. PATCHSTACK — `WHAT WE REJECT` 원문 (2026-08-05 신규 저장).**
     전제문: *"Reports falling into any of the categories below are out of scope and will be
     rejected — **even if they overlap with an accepted vulnerability type above**."*
     ⇒ **수용 타입에 들어도 여기 걸리면 탈락**한다. accepted 목록 통과가 끝이 아니다.

     **(a) User roles**
     ```
     Contributor-and-higher pre-requisite — only Unauthenticated, Subscriber, Customer, and
       similar custom roles remain in scope for the standard program.
     Custom roles whose capabilities exceed those of a Subscriber or Customer.
     ```
     **(b) Vulnerability types not in the accepted list**
     ```
     Sensitive data exposure, enumeration, content spoofing, full path disclosure, and similar
       low-impact information disclosures.
     Race conditions and blind SSRF.
     Open redirects, CRLF injection, XXE on non-impactful sinks, unvalidated redirects,
       CSV injection, clickjacking, and cross-frame scripting.
     ```
     **(c) Accepted types submitted without their conditions**
     ```
     XSS that is contributor-level stored, HTML-only, reflected involving nonces, or otherwise
       not site-wide stored / reflected with JS execution.
     DoS that does not crash or deface the entire site, depends on excessive user input volume,
       or is just expected functionality.
     File upload / deletion / download or LFI / RFI without full control over both path and extension.
     Privilege escalation that does not lead to contributor access or higher.
     Settings change without significant site impact.
     CSRF that does not chain into one of the accepted write actions.
     Broken access control on non-sensitive objects.
     ```
     **(d) Not processed outside the mVDP program**
     ```
     Price tampering or price manipulation — e.g. altering product prices, cart totals, discounts,
       or coupon values.
     Payment bypass — obtaining paid products, subscriptions, or access without completing payment.
     IDOR or broken access control limited to PII leakage, attachments, tickets, events, orders,
       or appointments.
     Stored XSS that does not affect all frontend or backend pages.
     Components with fewer than 1,000 active installations, unless the resulting CVSS score is
       8.5 or higher. Fewer than 100 active installations is always out of scope.
     ```
     **(e) Configuration & expected functionality**
     ```
     Vulnerabilities that only exist because a high-privilege user explicitly configured the
       component that way.
     Vulnerabilities where the plugin's own Permissions UI lets administrators grant a capability
       to a lower-priv role, exposing the issue to that role.
     Expected functionality is not a vulnerability — e.g. a contact form that allows uploads does
       not qualify as DoS just because someone could submit large quantities of entries.
     Re-ordering data, clearing cache, or manually triggering cronjobs / scheduled tasks.
     Vulnerabilities that stem from the underlying WordPress core version rather than the
       component itself.
     ```
     **(f) Submission requirements (걸리면 반려)**
     ```
     Reports must be written in English.  ·  tested against the LATEST version.
     Correct component slug/link/version (pro 이슈를 free 버전으로 내지 말 것).
     PoC must be step-by-step from a REMOTE ATTACKER's perspective, with HTTP requests,
       screenshots or videos. **WP-CLI or other server-side-only steps are NOT accepted.**
     Attach files; expiring third-party links are not accepted.
     Duplicates / already-published CVEs.  ·  같은 타입 다건은 한 리포트로 합칠 것.
     Vendor self-submissions (공개는 되지만 바운티 대상 아님).
     Unrealistic pre-requisites.  ·  Closed/abandoned/비공개 배포 컴포넌트.
     ```
     **(g) ⛔⛔ AUTOMATIC ONE-WEEK BANS — 이 프로젝트에 직접 걸리는 항목이 있다**
     ```
     Reports containing incorrect AI-generated assumptions.
     Reports that were clearly not tested against the actual plugin or theme.
     Reports that clearly do not meet the Patchstack bug bounty program rules.
     ```
     ⚠ **첫 줄이 우리다.** 이 저장소의 진단은 AI 보조이고, 실제로 이번 세션에만 venue 를 두 번 틀렸다.
     ⇒ **정적 판단만으로 제출하지 않는다** — 동적 재현(engine 3)과 §I 체이닝 결론이 붙지 않은 건은
     Patchstack 에 내지 않는다. "AI 가 이렇게 추정했다"가 리포트에 드러나면 **일주일 밴**이다.
     ⇒ WP-CLI 만으로 만든 재현 절차도 반려 사유다(f) — PoC 는 **원격 공격자 시점의 HTTP** 로 쓴다.
     우리 `poc.py`/`helper.php` 규격이 이미 그 형태라 맞지만, VERIFY 의 `wp eval` 명령을 제출 본문에
     그대로 옮기지 말 것.

     **①-O. PATCHSTACK 판정 순서 (Wordfence 와 별개다 — 순서대로 적고 각 단계 판정을 남긴다):**
     1. **설치수** — `< 100` **무조건 탈락** / `100–999` 는 **CVSS 8.5+** 일 때만 / `≥ 1,000` 통과
     2. **권한** — 미인증 · Subscriber · Customer · (Subscriber/Customer 를 넘지 않는) custom role 만.
        **Contributor 이상은 표준 프로그램 탈락**(mVDP 경로는 별개)
     3. **수용 경로 셋 중 하나에 드는가** — ①제로데이(22.4: 최신판·기본설정·동작 익스플로잇·
        **full site compromise**) / ②accepted type + 그 조건 / ③mVDP 등록 소프트웨어
     4. **REJECT 절에 걸리지 않는가** — 타입 미해당(b) · 조건 미충족(c) · mVDP 전용(d: **가격조작·
        결제우회·주문/첨부 IDOR·전역 아닌 stored XSS**) · 설정탓(e: **재정렬·캐시비움·크론 수동실행**)
     5. **제출 요건**(f) — 영문 · 최신버전 · **원격 공격자 시점 HTTP PoC**(WP-CLI 전용 절차 불가)
     ⇒ 3번을 통과해도 4번에서 떨어진다. 원문이 *"even if they overlap with an accepted vulnerability
     type above"* 라고 못 박는다.

     **② WORDFENCE — High Threat (설치수 ≥ 25 에서도 접수) + in-scope 목록 원문:**
     ```
     [High Threat — >= 25 active installs]
     * Arbitrary PHP File Upload or Read
     * Arbitrary PHP File Deletion
     * Arbitrary Options Update
     * Remote Code Execution
     * Authentication Bypass to Admin
     * Privilege Escalation to Admin

     [Common and Dangerous — >= 500 active installs]
     * Stored Cross-Site Scripting
     * SQL Injection

     [Explicitly In-Scope]
     * Stored Cross-Site Scripting
     * Reflected Cross-Site Scripting
     * Cross-Site Request Forgery, that has a considerable impact on a site's security
     * Missing Authorization, that leads to a considerable impact on a site's security
     * Arbitrary Content Deletion
     * SQL Injection
     * Insecure Direct Object Reference
     * Arbitrary File Upload
     * Arbitrary File Download/Read
     * Arbitrary File Deletion
     * Local File Include/Remote File Include
     * Directory Traversal
     * Privilege Escalation to Admin
     * Privilege Escalation to Non-Admin
     * Authentication Bypass to Admin
     * Authentication Bypass to Non-Admin
     * Remote Code Execution/Code Injection
     * Information Disclosure
     * PHP Object Injection
     * Intentional Backdoors Added by Developers that are Accessible by Threat Actors
     ```

     **⭐ 통합 사냥 대상 — 두 목록을 합쳐 중복 정리 (2026-08-04, 권한 조건은 뺀 타입 축).**
     ⚠ 두 열에서 `—` 의 뜻이 다르다: Patchstack 은 **닫힌 목록**이라 부재 = **제외**, Wordfence 는
     **열린 목록**이라 부재 = **예시에 안 적혔을 뿐**(지배 규칙은 "considerable impact to C/I/A").

     | # | 타입 | Patchstack | Wordfence |
     |---|---|---|---|
     | 1 | **SQL Injection** | 무조건 | ✅ (≥500) |
     | 2 | **RCE / Code Injection** | 무조건 | ✅ **High Threat (≥25)** |
     | 3 | **PHP Object Injection** | 무조건 | ✅ |
     | 4 | 의도적 백도어 | — (제외) | ✅ |
     | 5 | 임의 파일 업로드 | **경로+확장자 완전제어** | ✅ (PHP 면 High Threat) |
     | 6 | 임의 파일 다운로드/읽기 | **경로+확장자 완전제어** | ✅ (PHP 면 High Threat) |
     | 7 | 임의 파일 삭제 | **경로+확장자 완전제어** | ✅ (PHP 면 High Threat) |
     | 8 | LFI / RFI | **경로+확장자 완전제어** | ✅ |
     | 9 | Directory / Path Traversal | (LFI/RFI 로 흡수) | ✅ |
     | 10 | 권한 상승 | **Contributor 이상 획득** | ✅ Admin(High Threat)·Non-Admin |
     | 11 | 인증 우회 | (목록엔 없음; 폼엔 `Broken Authentication`) | ✅ Admin(High Threat)·Non-Admin |
     | 12 | BAC / Missing Authorization | **민감객체**(API키·시크릿[임팩트 입증]·비번해시·백업/SQL) | ✅ considerable impact |
     | 13 | IDOR | **유의미한 임팩트**. PII 단독·첨부·티켓·이벤트·**주문**·예약은 **mVDP만** | ✅ |
     | 14 | CSRF | **accepted write 로 이어져야** | ✅ considerable impact |
     | 15 | XSS | **사이트 전역 stored** 또는 **JS 실행 reflected** | ✅ stored(≥500)·reflected |
     | 16 | 설정 변경 / Arbitrary Options Update | **WP 옵션에 유의미한 영향** | ✅ **High Threat (≥25)** |
     | 17 | 임의 콘텐츠 삭제 | (폼에만) | ✅ |
     | 18 | 정보 노출 | (BAC / Sensitive Data Exposure 로 흡수) | ✅ |
     | — | **DoS** | 조건 3개 충족 시 ✅ | ❌ **All DoS 전면 제외** |
     | — | **SSRF** | ❌ 표준 제외 — zero-day(full site compromise) 또는 mVDP 만(2026-08-20b) | ❌ → 기본 **WPScan**(장악 zero-day/mVDP 면 Patchstack) |
     | — | **Open Redirect** | ❌ | ❌ → **WPScan 행** |

     - **결제·주문 계열은 두 곳 다 안 된다** — Patchstack 은 IDOR 조건에서 `orders` 를 명시 제외하고,
       Wordfence 는 `Business Logic Flaws`(결제 우회·가격 조작·주문 워크플로)를 명시 제외한다. **WPScan 행.**
     - **engine 7 (`rt/axes.py`) 커버리지 대조:**
       🟢 전용 = 1·**2**·3·5·**11**·12·15·16 · 🟡 부분 = 6·7·8·9·10·14·17·18 · 🔴 없음 = 4 백도어 · 13 IDOR
       (2 RCE 와 11 인증 우회는 2026-08-04 에 축이 생겼다. 남은 둘은 축의 효용이 낮은 쪽이다 —
        IDOR 은 "유의미한 임팩트"가 코드만으로 판정 불가, 백도어는 자동 탐지가 원래 어렵다.)

     **③ 툴킷 반영 (2026-07-30):** 위 목록에서 우리가 **1급 클래스로 못 보던 것**을 `rules.py` 에 추가했다 —
     `privilege_escalation` · `auth_bypass` · `options_write` · `file_delete` · `content_delete` ·
     `plugin_install` · `xxe`. `triage.py` 는 **이름만으로 임팩트가 결정되는 것**(auth bypass /
     privesc / arbitrary options update / RCE / plugin install)에 `+3.0`,
     **조건이 붙은 것**(업로드·삭제·다운로드·LFI·traversal·BAC·IDOR·content deletion·XXE)에 `+0.75` 를 준다.
     조건부에 큰 가중치를 주면 미디어 기능 있는 모든 플러그인이 떠올라 **잡음이 티어를 정하기 때문**이다.

   - **⭐ Wordfence 스코프 원문 (https://www.wordfence.com/threat-intel/bug-bounty-program/#scope,
     2026-07-29 열람). 요약하지 말 것 — 아래가 캐노니컬이다.**

     **① 설치수 문턱 — 취약점 종류마다 다르다. 이걸 제일 먼저 본다.**
     - **High Threat (≥ 25 설치)**: `Arbitrary PHP File Upload or Read` · `Arbitrary PHP File Deletion` ·
       `Arbitrary Options Update` · `Remote Code Execution` · `Authentication Bypass to Admin` ·
       `Privilege Escalation to Admin` (미인증 또는 Subscriber/Customer 로 악용 가능할 때)
       ※ 25~999 설치는 **wordpress.org 저장소 등록**이 조건.
     - **Common and Dangerous (≥ 500 설치)**: `Stored Cross-Site Scripting` · `SQL Injection`
       ※ 500~999 는 저장소 등록 조건, 프리미엄은 1,000 미만 제외.
     - **그 외 전부 (All Other Vulnerabilities)** — **연구자 티어별로 문턱이 다르다**:
       `Standard ≥ 50,000` · `Resourceful ≥ 10,000` · `1337 ≥ 500` 설치.
       ⇒ **우리 라운드의 1k~100k 밴드 상당수가 Standard 티어에선 문턱 미달이다.** venue 를 적기 전에
       설치수와 취약점 종류를 대조할 것.

     **①-b out-of-scope ASSETS — 취약점 종류와 별개로 걸린다 (2026-07-30 추가, 원문):**
     ```
     WordPress Core · All Automattic Products · All Facebook Products · All Google Products ·
     All Siteground Products · All Yoast Products ·
     Plugins or Themes Closed to Downloads or Sales at the time of submission ·
     any web service associated with a WordPress plugin or theme that is not run locally
       (such as an API running on a plugin vendor's website)
     ```
     - ⛔ **마지막 줄이 우리 유형에 자주 걸린다.** "미인증 호출이 **벤더 릴레이 API** 를 사이트 토큰으로
       때린다" 류(2026-07-30 `reviews-feed`)는 임팩트가 전부 벤더 웹서비스 경유라 **Wordfence 자산 스코프
       밖**이다. venue 를 적기 전에 임팩트가 로컬에서 끝나는지 확인할 것.

     **② Explicitly In-Scope Vulnerabilities (원문 목록):**
     ```
     Stored Cross-Site Scripting · Reflected Cross-Site Scripting · Cross-Site Request Forgery, that
     has a considerable impact on a site's security · Missing Authorization, that leads to a
     considerable impact on a site's security · Arbitrary Content Deletion · SQL Injection ·
     Insecure Direct Object Reference · Arbitrary File Upload · Arbitrary File Download/Read ·
     Arbitrary File Deletion · Local File Include/Remote File Include · Directory Traversal ·
     Privilege Escalation to Admin · Privilege Escalation to Non-Admin · Authentication Bypass to
     Admin · Authentication Bypass to Non-Admin · Remote Code Execution/Code Injection ·
     Information Disclosure · PHP Object Injection · Intentional Backdoors Added by Developers that
     are Accessible by Threat Actors
     ```
     **전제문 원문 (2026-08-04 복원 — 이전에는 마지막 절만 옮겨 적어서 목록이 닫힌 것처럼 읽혔다):**
     ```
     All issues in WordPress Plugins and Themes with a considerable impact to the confidentiality,
     integrity, and availability of a WordPress site are considered in scope of this program as long
     as they do not require high level permissions, such as administrator or editor
     (i.e. CVSSv3.1 PR:H) to exploit. The following is a list of some common vulnerabilities that
     will be accepted.
     ```
     - ⛔⛔ **`a list of SOME common vulnerabilities` — 이 목록은 예시이지 전부가 아니다.**
       지배 규칙은 타입이 아니라 **"considerable impact to C/I/A"** 다. 따라서
       **"이 목록에 없으니 Wordfence 는 안 된다"는 잘못된 추론**이다. 제외는 목록 부재가 아니라
       **Explicitly Out of Scope / Common False Positive / PR:H / 설치수 문턱**에 걸려야 성립한다.
       (반대로 **Patchstack 의 accepted types 는 닫힌 목록**이라 부재 = 제외다. 두 목록의 성격이 다르다.)
     - **판정 순서 (2026-08-05 재정렬 — 설치수를 맨 앞으로):**
       **① 설치수 문턱 × 취약점 티어** → ② PR:H? → ③ mid-level(Contributor/Author)? →
       ④ Explicitly Out of Scope? → ⑤ Common False Positive? — 다 통과하면 타입이 목록에 없어도 **in scope**.
     - ⛔ **설치수가 왜 ①인가: 제일 싸고(조회 1회) 제일 결정적인데, ⑤에 두었더니 거기까지 안 갔다.**
       2026-08-04b 라운드에서 `wp-remote-users-sync`(**6,000 설치**, Arbitrary Content Deletion) 를
       "Wordfence in-scope 목록에 있고 Subscriber 도 in scope" 라고 적어 venue 를 **틀리게** 냈다.
       둘 다 사실이지만 **둘 다 단독으로는 무의미하다** — 그 타입은 High Threat(≥25) 에도
       Common and Dangerous(≥500: stored XSS·SQLi 뿐) 에도 없으므로 **"All Remaining" = ≥50,000** 이
       필요했다. 6,000 은 그 8분의 1이다.
       **⇒ 타입 목록을 보기 전에 `설치수 × 티어` 부터 본다.** 타입이 맞아도 문턱에서 죽는다.
     - ⛔⛔ **같은 날 같은 부류의 오류를 하나 더 찾았다 — 이 규칙은 이미 있었는데 두 번 무시됐다.**
       `poc/wp_wp-nested-pages_3.2.15_.../submit.md` 가 *"Wordfence in scope: `editor` 는 수용되는
       Authentication Level 이다"* 라고 적어 두었다. **틀렸다.** `editor` 는 **제출 폼 드롭다운**에
       있을 뿐이고, 스코프 문서는 *"Any Vulnerability requiring PR:H to Exploit. **Administrator,
       Editor, and Shop Manager** roles … fall into this category"* 라고 **이름을 대서 제외**한다.
       그 팩은 venue 를 `WPScan only` 로 정정했다.
       **두 사례의 공통 실패는 하나다: 게이트를 순서대로 적용하지 않고, 눈에 먼저 띈 근거
       (타입 목록에 있다 / 드롭다운에 있다)로 결론을 냈다.**
       - 폼 드롭다운은 **세 플랫폼 공용 UI** 라 언제나 스코프보다 넓다. 이미 §3-3 에 *"폼에 필드/
         드롭다운이 있다는 것은 접수 가능의 근거가 아니다"* 라고 적혀 있었는데도 재발했다.
       - ⇒ **venue 를 적을 땐 위 ①~⑤ 를 순서대로 적고 각 단계의 판정을 남긴다.** "in scope 목록에
         있으니 된다" 는 문장은 그 자체로 미완성이다 — 어느 게이트를 통과했는지가 근거다.

     **③ Vulnerabilities Considered Out of Scope (원문 15항목 — 우리에게 걸리는 것 굵게):**

     **전제문 (2026-08-05 원문 대조로 추가 — in-scope 전제문과 같은 부류의 누락이었다):**
     ```
     Vulnerabilities that have a minimal impact on the security of WordPress sites, or are unlikely
     to be successfully exploited in the wild will likely be considered out of scope for the program
     and will be rejected for CVE assignment upon submission.
     ```
     ⇒ 목록 15개는 **예시가 아니라 명시 제외**지만, 그 위에 **"영향 미미 / 야생에서 악용 가능성 낮음"**
     이라는 포괄 조항이 하나 더 있다. 즉 **목록에 없어도 제외될 수 있다.**
     (in-scope 는 반대 방향으로 열려 있고, out-of-scope 도 열려 있다 — **양쪽 다 목록이 닫혀 있지 않다.**
     닫힌 목록은 Patchstack 의 accepted types 뿐이다.)

     ```
     Anything listed in 'Common False Positive Reports' · Business Logic Flaws where the demonstrated
     impact is primarily business-related rather than security-related (payment bypasses, pricing
     manipulation, discount/coupon abuse, order workflow abuse ...) · All DoS Vulnerabilities ·
     vulnerable packages/dependencies not verifiably exploitable in that plugin or theme ·
     Any Vulnerability requiring PR:H (Administrator, Editor, Shop Manager, or any role with
     unfiltered_html) · Any Vulnerability requiring mid-level authentication (Contributor, Author,
     or any role granted by an administrator) · Open Redirect · Server-Side Request Forgery ·
     race conditions not easily replicable in a common configuration ·
     Cache Poisoning without considerable demonstrable impact ·
     SSRF via DNS Rebinding (i.e. if wp_safe_remote_* or wp_http_validate_url() is in use, we do not
     consider the issue a valid SSRF vulnerability) ·
     **API Key Updates/Overwrites/Reads** · vulns exploitable only by an admin explicitly granting
     access (where that likelihood is minimal, or the granted feature is abusable) ·
     vulns requiring excessive brute force (case-by-case) ·
     **Private/Hidden/Draft/Pending/Password Protected Post Access**
     ```
     - ⭐ **DNS 리바인딩 항의 괄호가 실무적으로 중요한데 내 전사에 빠져 있었다** (2026-08-05 복원):
       `wp_safe_remote_*` 또는 `wp_http_validate_url()` 을 쓰고 있으면 **Wordfence 는 SSRF 로 안 본다.**
       ⇒ SSRF 후보를 볼 때 **어떤 HTTP 스택을 쓰는지 먼저 확인**한다(그 확인은 이미 CLAUDE.md 의
       `curl_*` vs `wp_remote_*` 항목에서 다른 이유로도 하고 있다 — 같은 한 줄이 두 판단을 준다).
     - ⛔⛔ **`Server-Side Request Forgery` 도 명시 제외다 — 그런데 제출 폼 드롭다운에는 SSRF 값이 있다.**
       2026-07-30 에 내가 **폼 드롭다운을 스코프 근거로 착각해** hide-my-wp SSRF 의 venue 에 "Wordfence 가능"
       이라고 적었다. 위 목록은 그 전날 내가 직접 원문으로 옮겨 둔 것인데도 적용하지 않았다.
       **규칙: venue 는 §Program Scope 원문으로만 판정한다. 폼에 필드/드롭다운이 있다는 것은 접수 가능의
       근거가 아니다.**(제출 폼은 세 플랫폼 공용 UI 라 스코프보다 넓다.)
     - ⛔ **`API Key Updates/Overwrites/Reads` 가 명시 제외다.** 즉 "post meta 에 저장된 API 키를 읽는다"
       는 각도는 **Wordfence 에선 못 쓴다**(2026-07-29 에 하마터면 이걸로 낼 뻔했다). 같은 결함이라도
       **고객 PII** 로 가야 `Information Disclosure` 로 산다.
     - ⛔ **`Private/Hidden/Draft/Pending/Password Protected Post Access`** — 미공개 글 열람 그 자체.
       `Content Disclosure (Private Content)` 타입이 제출 폼 드롭다운에 **있다는 것과 스코프가 받는다는
       것은 별개**다. **스코프가 이긴다.**
     - ⛔ **`Business Logic Flaws`(결제 우회·주문 워크플로 남용 등) 명시 제외** — 우리 주력이던 결제
       우회·주문 상태 조작 계열은 **Wordfence 불가, WPScan 행**이다.
     - ⛔ **SSRF·Open Redirect 도 명시 제외** (Patchstack 과 같은 방향).

     **④ Common False Positive Reports — 2026-08-05 원문 전체 대조로 재작성.**
     ⛔ **이전 판은 내 축약본이었고 20항목 가까이 빠져 있었다.** 게다가 원문은 **5개 범주로 묶여** 있는데
     그 구조도 없었다. 빠진 것 중 여럿이 **우리 축이 직접 만들어내는 모양**이다(아래 ⭐).
     전제문: *이 목록은 exhaustive 하지 않다 — 자주 반려되는 것들의 예시일 뿐이다.*

     **(1) Low-Impact or Theoretical**
     ```
     Theoretical vulnerabilities · Issues that lead to username enumeration ·
     Lack of HTTP security headers · Clickjacking · Full path disclosure · Coupon code exposure ·
     Wishlist updates · Google Maps API key access ·
     Endpoints without brute-force or rate limiting protections (rate limiting = server-side control) ·
     Any vulnerability with CVSS 3.1 < 4.0 that cannot be leveraged to a higher impact
     ```
     **(2) Injection & Client-Side (non-exploitable / low impact)**
     ```
     CSV Injection · CSS Injection · HTML Injection ·
     Self XSS (payload is not stored and only rendered upon the initial action) ·
     Reflected XSS via headers · XSS via SVG file uploads ·
     File uploads containing embedded client-side scripts or macros (e.g. XSS in PDFs) ·
     Malicious content stored in safe file types (e.g. PHP code inside a .jpg) ·
     Double extension file upload (.php.png) ·
     Safe filetype uploads (.jpg/.png) where upload functionality is intentional
     ```
     **(3) Authentication / Authorization / Access Control (expected or intentional behaviour)**
     ```
     IP Spoofing · CAPTCHA bypasses · CORS issues · Tabnabbing · TOCTOU ·
     Dismissing notices via CSRF or missing authorization ·
     CSRF on unauthenticated forms with no sensitive actions, or on read-only actions ·
     Missing authorization where: (a) a valid nonce protects the action AND
       (b) the nonce is not exposed to lower-privileged users ·
     Access keys or tokens used for authorization when adequately secure ·
     Arbitrary shortcode execution by Contributor-level users or higher ·
     High-level (Administrator, Editor, Shop Manager) XSS requiring unfiltered_html ·
     Intentional functionality restricted to administrators (PHP snippet plugins, tracking scripts) ·
     Intentional functionality where scope is appropriately limited ·
     User registration bypass where registration is intentionally enabled, or where it does not lead
       to privilege escalation ·
     Unlimited voting / liking / counting issues · 2 Factor Authentication Bypasses ·
     Missing authorization without a consequential C/I/A impact
     ```
     **(4) Environmental / Configuration-Based**
     ```
     Vulnerabilities only exploitable on EOL software (PHP, MySQL, Apache, Nginx, OpenSSL, ...) ·
     Any SQL injection requiring wp_magic_quotes to be disabled ·
     Vulnerabilities requiring local server access ·
     Vulnerabilities requiring unsafe PHP configuration changes (e.g. enabling allow_url_fopen) ·
     Secrets stored in plaintext that cannot be exploited through another vulnerability ·
     Uploaded files in publicly accessible directories where exposure does not lead to site compromise ·
     Software containing vulnerable dependencies not verifiably exploitable within the plugin/theme ·
     Information exposed when WP_DEBUG is enabled ·
     Vulnerabilities dependent on an administrator misconfiguring or insecurely configuring their
       settings or environment
     ```
     **(5) Browser Version Requirements**
     ```
     Vulnerabilities that only affect users of outdated or unpatched browsers (two stable versions
     behind the latest release)
     ```
     - ⭐ **우리 축이 직접 만들어내는 모양들이라 특히 중요한 신규 항목:**
       - **upload 축** — `Malicious content stored in safe file types (.jpg 안의 PHP)` 와
         `embedded client-side scripts/macros (PDF 안의 XSS)` 가 **둘 다 FP**다. 즉 업로드 축의
         `NO-EXT-CHECK` 는 **실행 가능한 확장자로 쓸 수 있어야** 값이 있다 — §H-7 의
         "경로+확장자 완전제어" 조건과 같은 말이고, 이제 **원문 근거가 붙었다.**
       - **authbypass 축** — `2 Factor Authentication Bypasses` 가 **FP 목록에 있다.** 2FA 우회를
         authbypass 로 올리면 Wordfence 에선 반려된다(Patchstack `Two Factor Authentication Bypass` 는
         수용 목록에 있으므로 **venue 가 갈린다** — 축이 그 모양을 물면 Patchstack 로 보낸다).
       - **xss 축** — `High-level (Admin/Editor/Shop Manager) XSS requiring unfiltered_html` 이 FP다.
         xss 축의 site-wide 판정이 관리자 화면에 걸리면 그건 Wordfence 행이 아니다.
       - **nonce 축** — `Access keys or tokens used for authorization when adequately secure` 가 FP다.
         "논스는 인가가 아니다"는 우리 원칙과 충돌하지 않는다: 저권한자에게 노출되지 않는 **적절히 안전한
         토큰**이면 그건 인가로 인정된다는 뜻이다. 축이 `NO-GUARD` 를 찍어도 **누가 그 토큰을 읽나**를
         실측해야 하는 이유가 하나 더 생긴 것.
     - **`Issues that lead to username enumeration` 는 FP** → 사용자 열거를 대표 임팩트로 내세우지 말 것.
     - 미인가 FP 규칙은 **(a)와 (b)가 모두 참일 때만** 리젝이다. 플러그인이 저권한자/방문자에게 nonce 를
       내주면 (b)가 거짓이라 **이 조항에 안 걸린다** — 그 문장을 리포트 맨 앞에 놓는다.
     - `Any SQL injection requiring wp_magic_quotes to be disabled` 가 FP 인 것은 우리 §H-2 와 정확히 같은 얘기다.
     - **Self XSS 의 원문 정의를 그대로 쓴다**: *payload 가 저장되지 않고 최초 동작에서만 렌더된다.*
       (2026-08-04 `sumome` 의 `$_COOKIE['__smToken']` 건을 이 정의로 닫았다.)
     - **`Contributor`·`Author` 는 "mid-level authentication" 으로 명시 제외.** → Contributor 건은 Wordfence **불가**(Patchstack 공개폼도 하드블록) → **WPScan 단독**.
     - ⚠ **스코프 제외 항목이 대표 임팩트면, 다른 타입으로 갈아끼워 우회하지 말 것.** 같은 결함에서
       **스코프 안에 드는 별개의 임팩트**(예: 미공개글 열람 ✗ 이지만 post meta 의 시크릿 유출 ✓)가
       **실제로 증명**됐다면 그걸 대표로 올리는 건 정당하다. 다만 그 시크릿이 **우리가 심은 것뿐**이라면
       증명이 아니다 — 실제 플러그인이 그 자리에 시크릿을 넣는 사례를 대야 한다. 못 대면 WPScan 행.
     - **CVSS 3.1 < 4.0 은 접수 불가.**
     - **미인가(Missing Authorization) 오탐 규칙이 핵심이다:** *"A valid nonce protects the action / **The nonce is not exposed to lower-privileged users**"* 둘 다 맞으면 리젝. 즉 **플러그인이 저권한자에게 nonce 를 내주는 경우는 이 리젝 조항에 걸리지 않는다** — 그 문장을 리포트 맨 앞에 놓는다.
     - *"Missing authorization **without** a consequential C/I/A impact"* 와 *"Dismissing notices via CSRF or missing authorization"* 는 오탐 처리 → **알림 닫기·정렬순서 저장 같은 사소한 쓰기를 대표 임팩트로 내세우지 말 것.** 가장 무거운 결과를 앞에 두고, 사소한 것은 부수로만 적는다.
   - **⭐⭐ WPScan — Editor+ 는 멀티사이트에서 악용 가능해야 받는다 (2026-08-04, 실제 제출 응답으로 확인).**
    원문: *"Editor+ vulnerabilities will only be accepted if they can be exploited in a multisite
    environment. Please only submit this vulnerability if you have confirmed that it can be exploited
    in a multisite environment."*
    - **왜 타당한가:** 싱글사이트의 Editor 는 이미 `unfiltered_html` + `edit_others_posts` 를 가진
      준-관리자라 "Editor 가 뭘 더 한다"가 대개 경계를 넘은 게 아니다. **멀티사이트에서는 그 권한이
      박탈되고 각 서브사이트가 독립 보안 경계**가 되므로, 거기서 증명돼야 의미가 생긴다.
    - **무엇을 증명해야 하나 — "멀티사이트에서도 된다"가 아니라 "서브사이트 경계를 넘는다".**
      멀티사이트는 `wp_users`·`wp_usermeta`·`wp_blogs`·`wp_sitemeta` 를 **네트워크 전역**으로 공유하고
      모든 서브사이트가 같은 DB 연결을 쓴다. 그래서 SQLi·LFI·파일읽기 계열은 서브사이트 하나에서
      **네트워크 전체 읽기**가 되고 이게 곧 크로스-테넌트 유출이다.
    - **실측 예 (reorder-post-within-categories 2.14.5, 3-사이트 서브디렉터리 네트워크):**
      Super Admin 아님 / 메인 사이트 비멤버 / 다른 서브사이트 비멤버 / `unfiltered_html` 없음인
      Editor 가 ① `wp_users.user_pass`(Super Admin 해시) ② 다른 서브사이트의 `wp_3_options` 값
      ③ `wp_sitemeta.site_admins` 를 전부 읽어냈다(3/3, 자기 사이트 읽기를 양성 대조군으로 둠).
    - ⚠ **재현 함정 둘 (둘 다 그럴듯한 거짓 음성을 만든다):**
      1. **멀티사이트는 호스트명으로 사이트를 라우팅**한다. 컨테이너 안에서 `Host: host.docker.internal`
         로 치면 `wp_blogs` 의 어느 행과도 안 맞아 **네트워크 홈으로 302** 되고, 이게 "Editor 가 거부당함"
         과 구분이 안 된다. **호스트에서** 쳐야 한다.
      2. 랩을 멀티사이트로 바꿀 땐 `wp core multisite-convert` 후 **리라이트 규칙 + `AllowOverride All`**
         이 필요하다(공식 이미지 기본값은 `AllowOverride None` 이라 `.htaccess` 가 통째로 무시된다).
    - **되돌리기:** `--all-databases` 덤프에서 DB 하나만 잘라 복원하면 **헤더가 날아간다** →
      `SET SQL_MODE='NO_AUTO_VALUE_ON_ZERO'`(`0000-00-00` 기본값 거부)와 `SET NAMES utf8mb4`
      (다바이트 유니크키 충돌)를 손으로 다시 붙여야 한다.
  - **⇒ 3-venue 판단 요약:** Contributor 이상 필요 → WPScan 단독 / Subscriber·Unauth 이면 세 곳 모두 가능(Patchstack 은 여전히 §3-3 의 accepted-type 조건을 따로 통과해야 한다). **어디에도 억지로 끼워맞추지 말 것.**
   - ⚠ 폼에 *"Have you reported this to another vendor, other than the software vendor?"* 항목이 있다 → **다른 venue 에 이미 냈다면 정직하게 `Yes`.** 제출처를 사람이 고르므로, submit.md 는 세 섹션을 모두 완성해 두고 그 판단만 상단 VENUE 노트에 남긴다.
- 공개원칙 경고문·"제출 전 체크리스트" 섹션은 **넣지 않는다**(불필요).
- **⚠ 세 섹션(A=Patchstack, B=WPScan, C=Wordfence) 모두 항상 폼의 모든 필드를 빠짐없이 채운다 (2026-07-24 사용자 지시, 2026-07-29 Wordfence 추가).** venue 판단(WPScan이 맞다/Patchstack 스코프 밖이다)이 **어느 한 섹션을 축약하거나 "reference only"로 비우는 근거가 되어선 안 된다.** 사용자가 제출처를 직접 고르므로, 둘 다 그대로 폼에 옮겨 담을 수 있는 완전한 상태여야 한다. venue 안내는 상단 `VENUE` 노트에만 두고 — 그 판단 때문에 `Vulnerability title`/`How to reproduce`/`Additional information` 같은 **필수 필드를 누락하지 말 것.** (실패 사례: quick-adsense payment bypass submit.md 에서 "Patchstack은 mVDP 참고용"이라 보고 B 섹션의 `How to reproduce`·`Vulnerability title`을 뺐다가 지적받음.) 필수 필드 순서 — WPScan §3-3-5, Patchstack §3-3 하단 참고.
- 정직성: 심각도·권한요건·전제조건 부풀리지 않기. 미확정은 "not_confirmed". 이미 공개된 CVE면 상단에 "**신규 제출 금지(중복)**" 경고.
- **제출처 선택 — Patchstack 바운티 스코프 (2026-06-01 개정, 폼 직접 확인 2026-07-24):** Patchstack **유료 바운티**는 매우 좁다. 우리가 뽑는 "인증된 저임팩트 미인가" 류는 대부분 **스코프 밖**이니 헷갈리지 말 것.
  - **권한(Pre-requisite) — 표준 바운티 vs mVDP 에서 선택 범위가 다르다 (2026-07-24 DOM 실측 → 2026-08-21 사용자 정정):** 드롭다운에 항목은 10개가 렌더된다.
    - **표준 바운티에서 선택 가능:** `Unauthenticated · Subscriber · Customer · Custom role` (`aria-disabled` 없음, opacity 1)
    - **표준 바운티에서 비활성(회색+툴팁 "is outside the Bug Bounty Program scope … cannot be selected"):** `Contributor · Author · Editor · Administrator · Super admin · Shop manager` — 전부 **`aria-disabled="true"`, opacity 0.5**
    - **⭐ mVDP 제출 시에는 Contributor 등이 선택 가능하다 (사용자 확인 2026-08-21).** 표준 바운티에서만 aria-disabled 이고, mVDP 대상이면 드롭다운에서 그대로 고를 수 있다.
    - ⚠ **표준 바운티에서 "Custom role" 로 우회하지 말 것** — Patchstack 은 "custom roles whose capabilities exceed those of a Subscriber or Customer" 를 명시 리젝하며, Contributor 는 `edit_posts` 를 가져 Subscriber 를 초과한다.
  - **⇒ 표준 바운티: Contributor 이상 건은 Patchstack 에 제출 불가 → WPScan 행.** 단, **mVDP 등록 소프트웨어**이면 Contributor 등을 드롭다운에서 직접 골라 **Patchstack mVDP 로 제출**한다. mVDP 등록 여부는 `patchstack.com/database/vdp` 검색으로 확인(1,218개, `mvdp_scope.json`). 실제 판정 예: `wpematico` Contributor SSRF(라운드22) → 디렉터리 미등록 → **WPScan**; `woo-suggestion-engine` Contributor SQLi → mVDP 등록 → **Patchstack mVDP(Contributor 선택)**.
  - **📌 캐노니컬 수용 타입 원문은 §3-3 의 `⭐⭐ 캐노니컬 수용 타입 원문` 블록 하나뿐이다** (위쪽, Wordfence 원문 바로 옆).
    아래 한글 요약이 그 원문과 충돌하면 **원문이 우선**이다.
    (2026-08-04: 같은 목록이 이 문서 안에 두 번 있었다. 그때는 글자까지 같았지만, Patchstack 이
     목록을 고치는 순간 한쪽만 갱신될 자리였다. 한 곳으로 합쳤다.)
    - ⚠⚠ **SSRF 는 표준 Bug Bounty 프로그램 스코프에서 제외 — zero-day 또는 mVDP 등록 소프트웨어만 예외
      (사용자 정정 2026-08-20b, 패치스택 가이드라인).** 원문: *"SSRF is no longer in scope for the standard
      Bug Bounty Program unless the report qualifies as a zero-day or targets mVDP-scope software."*
      ⇒ **이게 최신·확정 규칙이고, 같은 날 앞서 적었던 "concrete impact 면 표준 수용" 은 폐기한다.** concrete
      impact(내부접근/메타데이터/포트스캔)는 **표준 프로그램 자동 통과가 아니라** (a) zero-day 의 *full site
      compromise* 판단, (b) mVDP 제출의 measurable impact 에만 쓰인다.
      - **zero-day(guideline 22.4) 요건:** 최신 안정판 · 기본 설정 · 동작 익스플로잇 + **full site compromise**
        (미인증/구독자/고객). ⇒ **SSRF 가 사이트 전체 장악까지 가는 경우만** 표준 수용이고, 이는 드물다.
        제3자 API 키 유출(clariti)·내부 포트 오라클(wp-meta-data)은 **full site compromise 가 아니라 미달**이다.
      - **mVDP:** 슬러그가 `patchstack.com/database/vdp` 에 등록돼 있으면 mVDP 로 조율 가능(상금 없음).
      - ⇒ 실무: SSRF 는 기본 **WPScan 행**, zero-day(장악) 이거나 mVDP 등록일 때만 Patchstack. `venue.py` 가
        인코딩한다: `ssrf`/`blind-ssrf` = `PS-zeroday/mVDP-only`(기본 OUT, `--zero-day` 면 full-site-compromise
        요건과 함께 CONDITIONAL). 회귀 `scripts/tests/test_venue.py`.
    - ⚠ 기존 한글 요약이 **DoS 조건 두 개를 빠뜨리고 있었다** → 원문대로: "**어떤 환경에서도 재현 가능**"
      하고 "**과도한 입력량이나 정상 기능에 의존하지 않을 것**".
  - **받는 타입 + 조건(하나라도 충족):** SQLi · 임의 파일 업로드/삭제/다운로드(**경로+확장자 완전제어**) · RCE · PHP Object Injection · 설정변경(**사이트에 유의미한 영향**) · 권한상승(**최소 Contributor 획득**) · LFI/RFI(**경로+확장자 완전제어**) · **BAC(민감객체 접근 — API키/시크릿/비번해시/백업·SQL, 임팩트 입증)** · **IDOR(유의미한 보안영향;** ⚠ **명시적 제외: 단순 PII 단독 · 첨부/티켓/이벤트/주문(order)/예약과의 상호작용 → 바운티 불가, mVDP 만.** 2026-07-26 R50 에서 내가 이 줄을 안 보고 wp-helper-lite 미인증 주문취소/결제확인위조 건의 submit.md 에 'Patchstack 시도 가능'이라 잘못 적었다가 사용자 지적으로 정정 — **venue 를 쓰기 전에 반드시 이 줄을 다시 읽을 것.** 그리고 **막혔다고 다른 타입으로 갈아끼우지 말 것**: BAC 는 *민감객체*(API키/시크릿/비번해시/백업) 요구, Settings Change 는 *WP 옵션/설정* 요구, DoS 는 *사이트 전체 크래시/디페이스* 요구 — 주문 상태 조작은 어디에도 정직하게 안 맞고 리뷰어가 IDOR-on-orders 로 재분류해 리젝한다. → **WPScan 행**) · **CSRF(위 accepted write 액션 중 하나로 이어져야)** · **XSS(사이트 전역 stored 또는 JS실행 reflected만; contributor-level·HTML-only·nonce끼는 reflected 리젝)** · DoS(전체 사이트 크래시/디페이스).
  - **명시적 리젝(중요):** contributor-level stored XSS / **비민감 객체 BAC** / accepted write 로 안 이어지는 CSRF / **admin-notice dismiss 만 하는 CSRF·access-control** / multi-step CSRF / Contributor 미만 권한상승 / 유의미영향 없는 설정변경 / open redirect(원천 제외) / **SSRF 전부(표준 프로그램 제외 — zero-day[full site compromise] 또는 mVDP 만 예외, 2026-08-20b)** / race condition(<7.1) / AC:H 필요건.
  - **설치수:** **1,000 미만이면 CVSS 8.5+ 아니면 mVDP만.**
    ⭐ **추가 (2026-08-05 원문): `Fewer than 100 active installations is always out of scope.`**
    100 미만은 CVSS 와 무관하게 **무조건 제외**다 — 8.5+ 예외가 적용되는 것은 100~999 구간뿐이다.
  - **⇒ venue 판단:** 위 조건 다 통과하면 Patchstack 바운티; **아니면 (a) WPScan**(Contributor/Author 받고 저임팩트 BAC/CSRF·XSS 도 CVE 발급) **또는 (b) Patchstack mVDP**(해당 소프트가 mVDP 등록 시, 조율만·상금 없음). **권한/임팩트를 부풀려 끼워맞추지 말 것** — 정직하게 두고 제출처를 바꾼다. submit.md 상단에 venue 명시.
  - **Patchstack 폼 필드 순서:** Submitter(name/email/website) → Component type(dropdown) · Affected component · Component slug · Component link · **Prefix**(dropdown, 기본 `≤`) · **Affected version(s)** · **Pre-requisite**(dropdown) · **OWASP 2021 Vulnerability class**(dropdown) · **OWASP 2021 Vulnerability type**(dropdown) · Vulnerability description(1–2문장) · How to reproduce · Additional information · 파일첨부(최대 5개/100MB) · 동의 체크. (WPScan 과 달리 **Affected version 칸이 따로 있음**, PoC 는 "How to reproduce"에 넣고 첨부로.)
  - **진짜 Subscriber/Unauth 로 트리거되는지 코드로 전수확인:** 그 sink 를 쓰는 모든 `update_post_meta`/write + 모든 `wp_ajax`(nopriv 포함) + REST 라우트.
- 분리형도 허용: 원하면 `submit_patchstack_EN.md`/`_KO.md`/`submit_wpscan_EN.md`/`_KO.md` 4파일로 쪼개도 내용 동일.

### 3-4. poc.py — 자동 익스플로잇 (영문)
- 자체 완결 HTTP 스크립트(로그인→토큰/nonce→공격→성공판정). 상단 docstring에 엔드포인트·CWE·전제조건·"LOCAL LAB ONLY".

## 3-5. ⭐ venue 헤더는 `venue.py` 가 생성한다 — 기억으로 쓰지 않는다 (2026-08-05 신설)

PoC 폴더를 만들면 **제일 먼저** 이걸 돌리고, 출력 블록을 `submit.md` 맨 위(§0 위)에 그대로 붙인다.

```bash
python scripts/venue.py --slug <slug> --type <타입> --privilege <역할> --cvss <점수>
python scripts/venue.py --list-types      # 캐노니컬 타입 목록
```

- **설치수는 wordpress.org API 로 자동 조회**되어 헤더에 찍힌다 — 내가 기억하거나 빠뜨릴 수 없다.
- 게이트를 **순서대로** 적용하고 각 단계 판정을 남긴다(Patchstack §3-3 ①-O / Wordfence 판정 순서).
- **`CONDITIONAL` 은 "된다"가 아니다.** `bac` 의 민감객체, 업로드의 경로+확장자 완전제어, XSS 의
  사이트 전역 여부처럼 **코드를 읽어야 아는 조건**은 자동 판정하지 않는다. 확인한 뒤에만
  `--met <조건키>` 로 다시 돌려 `IN` 을 받는다.
- ⛔ **이 도구가 존재하는 이유:** 규칙은 전부 이 문서에 적혀 있었는데도 2026-08-04/05 에 venue 를
  **두 번 틀렸다**(둘 다 게이트를 순서대로 안 밟고 눈에 먼저 띈 근거로 결론). 그리고 Patchstack 은
  *"reports containing incorrect AI-generated assumptions"* 를 **자동 1주 밴** 사유로 명시한다.
- 회귀 테스트 `python scripts/tests/test_venue.py` — 그 두 오판을 케이스로 박아 뒀다(19케이스).

## 4. 견본 — `templates/poc/` 에서 복사해 시작한다

```bash
cp -r templates/poc "poc/wp_<slug>_<ver>_<vulntype>"
```

`templates/poc/` 에 **네 파일의 빈 골격**이 들어 있다(`submit.md` · `VERIFY.md` · `poc.py` · `helper.php`).
섹션 제목·순서·드롭다운 자리·경고문이 이미 규격대로 박혀 있으니 `<...>` 자리만 실제 값으로 바꾸고
안내용 주석(`<!-- ... -->`, `/* ... */`)을 지우면 된다.

> **⭐ 이 디렉터리가 있는 이유 (2026-07-27 사용자 지적).** `poc/` 는 gitignore 라서
> **새로 클론한 환경에는 참고할 실물이 하나도 없다.** 그런데 §4 는 원래 "가장 가까운 기존 poc 폴더를
> 열어 맞춰라"였다 — 즉 **새 환경에서는 실행 불가능한 지시**였고, 기억에 의존하게 만들어
> R52·R55 의 규격 이탈을 유발한 바로 그 구조였다. 그래서 골격을 **추적되는 파일로** 저장소에 넣었다.
> 이제 새 환경에서도 견본이 항상 존재한다.

기존 결과물이 로컬에 있다면 보조로 함께 열어 톤을 맞춰도 좋지만, **기준은 이 문서와 `templates/poc/` 다.**
과거 산출물에 앵커링하지 말 것(그렇게 해서 틀린 형식이 복제된 적이 있다).

### 4-1. ⭐⭐ 완성하면 반드시 린터를 돌린다 — `scripts/check_poc.py` (2026-08-19 신설)

```bash
python scripts/check_poc.py poc/wp_<slug>_<ver>_<vulntype>   # 한 패키지
python scripts/check_poc.py --all                            # poc/ 전체
```
**문서만으로는 또 흘러간다** — 이 규격 이탈이 R55·2026-08-19 에 반복됐고(매번 명세를 안 열고 기억/이전
출력으로 씀), 그래서 밴드 질문·체이닝·venue 처럼 **기계로 막았다.** 린터가 §3-3 enum 을 그대로 박아 두고
검사한다:
- Patchstack 절에 `Vulnerability title` 폼필드가 있으면 **ERROR**(자동 생성이라 없어야 함, line 166).
- Patchstack `Pre-requisite` 가 드롭다운 10개 값(`Unauthenticated·Subscriber·Customer·Custom role·
  Contributor·Author·Editor·Administrator·Super admin·Shop manager`) 밖이면 ERROR
  (`None` 금지; unauth → `Unauthenticated`). Contributor 이상은 **표준 바운티에서는 aria-disabled** 이지만
  **mVDP 제출 시 선택 가능**하다(2026-08-21 사용자 확인).
- Patchstack OWASP class/type, WPScan type, Wordfence auth level 이 enum 밖이면 ERROR
  (`Missing Authorization` → `Broken Access Control` 힌트 포함).
- 남은 템플릿 플레이스홀더(`<slug>`·`RT_X_`·`rt_x_seed` 등)가 있으면 ERROR — **poc.py/helper.php 를 골격째
  방치한 사고를 정확히 잡는다.**
- ⭐ **제출처별 PoC 존재 검사 (2026-08-24 추가)** — 각 절에 **실제 PoC** 가 있어야 ERROR 를 면한다:
  A. Patchstack `How to reproduce` 코드블록에 `curl ` 또는 (CSRF 면) `<form` 이 있어야 하고,
  B. WPScan `PoC (cURL)` 에 `curl `, C. Wordfence `Proof of Concept` 에 실제 코드(poc.py 본문 등)가 있어야 한다.
- ⭐ **템플릿 지시문 잔존 검사 (2026-08-24 추가)** — Wordfence `Proof of Concept` 에 `(poc.py 내용을
  붙여넣는다)` 가 남아 있거나, 템플릿 안내 주석(`POC_FORMAT.md §3-3`·`이 주석은 완성본에서 지운다` 등)이
  결과물에 남으면 ERROR.
- VERIFY.md 9개 고정 섹션 누락/순서, submit A/B/C 순서, Wordfence Impact 200자, 섹션 존재도 검사.
- 회귀 테스트 `scripts/tests/test_check_poc.py`. **exit 0 이어야 제출 준비 완료로 본다.**

> ⛔ **2026-08-24 재발 — 그리고 진짜 원인은 "린터를 안 돌린 것"이다.** vikrestaurants·dashboard-notes 두
> 패키지에서 (a) Wordfence `Proof of Concept` 를 `(poc.py 내용을 붙여넣는다)` 로 방치했고 (b) dashboard-notes
> 의 Patchstack `How to reproduce` 에 curl 이 하나도 없었다(CSRF `<form>` 만 있었다). 린터는 2026-08-19 부터
> 있었지만 **그 세션에 돌리지 않았고**, 게다가 이 두 구멍(제출처별 PoC 존재·지시문 잔존)을 검사하지 않았다.
> 구멍은 위 두 줄로 메웠다. **교훈: 4파일을 다 쓴 직후, KB confirmed 기록 전에 `check_poc.py <folder>` 를
> 무조건 돌린다 — "다 됐다" 판단의 조건이 내 눈이 아니라 exit 0 이다.**

## 5. 흐름
확정(engine3 동적 재현 성공) → `poc/wp_<slug>_<ver>_<type>/` 폴더 + 위 4파일 생성 → **`check_poc.py` 로 규격
검사(exit 0)** → KB에 confirmed 기록. 외부 제출·책임공개는 **사람이** 수행(Claude는 제출하지 않음).
