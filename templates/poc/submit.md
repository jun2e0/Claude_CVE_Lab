# Submission Pack — <Plugin Name> ≤ <version> · <one-line summary>

<!--
  ⚠ POC_FORMAT.md §3-3 의 골격이다. 이 주석은 완성본에서 지운다.

  이 파일에는 **제출 폼에 그대로 옮겨 담는 것만** 넣는다. 분석·근거·한계는 VERIFY.md 와 KB 레코드에
  이미 있으므로 여기 두 번 쓰지 않는다. 넣지 않는 것:
    - `## 0. Shared facts` / `Root cause` / `Honest impact bounds`  → VERIFY.md 에 있다
    - `A′/B′/C′` 한국어 전용 섹션                                   → 필드 밑에 인용구로 붙인다
    - Checkboxes 칸                                                → 제출자가 직접 체크한다
    - Video Demonstration 촬영 가이드                              → 필요할 때 따로 요청받아 만든다
    - "접수 불가라 채워만 둔다" 같은 안내문                          → 판단은 §제출처에만 쓴다

  ⚠ 섹션 순서 **A = PATCHSTACK, B = WPSCAN, C = WORDFENCE 고정**. venue 판정이 어떻든
    **셋 다 항상 완전히 채운다** — 사용자가 제출처를 직접 고른다.
  ⚠ 드롭다운 값은 상상해서 쓰지 말고 POC_FORMAT.md §3-3 의 enum 에서 그대로 고른다.
    특히 `Missing Authorization` 은 Patchstack 목록에 **없다** → 일반 미인가는 `Broken Access Control`.
    Wordfence 는 임팩트 축이 라벨에 박혀 있다 → `Missing Authorization with <C|I|A> Impact`.
-->

## 제출처

**<WPScan | Patchstack | Wordfence>** <한 곳입니다 / 두 곳입니다>.

| | |
|---|---|
| 플러그인 | `<slug>` (<표시 이름>) |
| 설치 수 | **<N>** |
| 영향 버전 | **≤ <version>** |
| 권한 | **<미인증 | 구독자 | …>** |
| CVSS 3.1 | **<점수>** — `AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?` |

<!-- 아래 두 단락은 `python scripts/venue.py --slug <slug> --type <타입> --privilege <역할> --cvss <점수>`
     출력을 옮겨 쓴다. 게이트가 여러 개 걸리면 **전부** 적는다 — 하나만 적으면
     "설치수만 늘리면 되나"로 오독된다. -->

**Patchstack — <제출 가능 | 제출 불가>.** <이유. 수용 타입 목록은 닫힌 목록이라 부재 = 제외이고,
REJECT 절(타입 미해당 / 조건 미충족 / mVDP 전용 / 설정탓)에도 걸리는지 본다.>

**Wordfence — <제출 가능 | 제출 불가>.** <이유. ①설치수 × 타입 티어(High Threat ≥25 /
stored XSS·SQLi ≥500 / 그 외 ≥50,000) ②PR:H(Admin·Editor·Shop Manager) ③mid-level(Contributor·Author)
④명시 제외 타입 ⑤Common False Positive — 걸리는 것을 전부.>

---

# A. PATCHSTACK

```
Component type
Plugin
```
```
Affected component
<표시 이름>
```
```
Component slug
<slug>
```
```
Component link
https://wordpress.org/plugins/<slug>/
```
```
Prefix
<=
```
```
Affected version(s)
<version>
```
<!-- ⚠ Pre-requisite 는 이 4개만 선택 가능하다 (POC_FORMAT §3-3 line 705). "None" 은 없다 → 미인증이면 Unauthenticated.
     Contributor·Author·Editor·Admin 은 폼에서 aria-disabled(선택 불가) = 그 권한이면 Patchstack OUT. -->
```
Pre-requisite
<Unauthenticated | Subscriber | Customer | Custom role>
```
```
OWASP 2021: Vulnerability class
<A1: Broken Access Control | A3: Injection | …>
```
```
OWASP 2021: Vulnerability type
<enum 에서 그대로>
```
<!-- ⚠ Patchstack 라이브 폼에는 수동 `Vulnerability title` 입력란이 없다 (POC_FORMAT §3-3 line 166).
     제목은 컴포넌트+버전+타입으로 자동 생성되므로 폼 필드로 넣지 않는다.
     참고용 제목(폼에 안 넣음): <Plugin> <= <version> - <타입> via <함수/엔드포인트> -->
<!-- ⚠ Patchstack 은 이 필드에 Markdown 을 렌더한다 (2026-08-24 확인).
     함수·파일명은 `inline code`, 강조는 **bold**. <tag> 를 본문에 넣으면 HTML 로 해석되므로
     페이로드는 반드시 4-space 들여쓰기 코드블록 안에 넣는다. -->
```
Vulnerability description
The `<function_name>` handler in `<file>` lacks <무엇이 빠졌는지>. An <unauthenticated user / subscriber-level user> can <무엇을 할 수 있는지>.
```
> **한국어**: <위 설명의 번역>

<!-- ⚠ Patchstack 은 이 필드에 Markdown 을 렌더한다 (2026-08-24 확인).
     ⛔ `# N.` 으로 단계를 매기면 H1 으로 렌더된다 → `**N.**` bold 로 매긴다.
     ⛔ curl / <form> / <script> 등 코드·페이로드는 4-space 들여쓰기 코드블록에 넣는다
        (안 넣으면 <tag> 가 HTML 로 해석되거나 특수문자가 깨진다).
     ⛔ 함수·파일명은 `inline code` 로 감싼다.
     ⚠ Patchstack 은 "step-by-step from a REMOTE ATTACKER's perspective, with HTTP requests" 를 요구하고
     **WP-CLI 전용 절차는 반려**한다(POC_FORMAT §3-3 (f), ①-O.5). ⇒ 이 칸은 서술형이 아니라 **실제 curl HTTP
     요청**으로 쓴다. 미인증이면 쿠키/nonce 없이, 인증이면 로그인 쿠키를 -b 로 싣는다(-b "wordpress_logged_in_...").
     판정은 응답이 아니라 남은 상태(§E-2)로 하되, 상태 확인도 가능하면 HTTP 로 보인다. TARGET 을 사이트 호스트로 바꾼다.
     반사형 XSS 는 실제 JS 실행을 위해 3번에 자동 제출 <form>+<script> 를 함께 넣는다. -->
```
How to reproduce
Preconditions: <전제조건. 벤더 지원 구성인지 명시. 없으면 "none".> Replace TARGET with the site host.

**1. Baseline** — a bogus action returns WordPress's standard refusal (proves the difference below is the finding)

    curl -s -o /dev/null -w "%{http_code}\n" -X POST "https://TARGET/wp-admin/admin-ajax.php" --data "action=rt_bogus"
    # -> 400

**2. Attack** — the remote attacker's HTTP request (미인증: 쿠키/nonce 없음 / 인증: `-b "wordpress_logged_in_...=..."` 로 세션)

    curl -s -X POST "https://TARGET/wp-admin/admin-ajax.php" \
      --data "action=<action>" \
      --data-urlencode "<param>=<payload>"
    # -> <expected: HTTP status + Content-Type + 반사/저장된 증거 문자열>

**3. Verify** — <판정 — 응답이 아니라 남은 상태로(§E-2). 상태 확인 HTTP 요청이 있으면 여기에.>

    <상태 확인 curl 이 있으면 여기에 넣는다>

<반사형 XSS 면 실제 실행 전달용 자동 제출 폼 — 코드블록 안에 넣어야 Markdown 이 HTML 로 해석하지 않는다:>

    <form action="https://TARGET/wp-admin/admin-ajax.php" method="POST">
      <input name="action" value="<action>"><input name="<param>" value="<payload>"></form>
    <script>document.forms[0].submit();</script>

**Lab verification:** <WP/PHP/MySQL 버전, 활성 플러그인, 심어 둔 카나리 — step 2 의 curl 이 실제로 무엇을 돌려줬는지>
```
> **한국어 (전제조건·재현)**: <번역>

<!-- ⚠ Patchstack 은 이 필드에 Markdown 을 렌더한다 (2026-08-24 확인).
     파일:라인은 `inline code`, CWE·CVSS 는 **bold**, Fix 는 4-space 들여쓰기 diff 블록. -->
```
Additional information
**Root cause:** `<file>:<line>` — <무엇이 빠졌고 형제 코드가 무엇을 하는지>

**CWE:** CWE-### <name>
**CVSS 3.1:** `<AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?>` (<점수>)

**Limits:** <실측한 한계 — 안 되는 것도 적는다>

**CVE due diligence:** <중복 아님을 뒷받침하는 CVE 실사 결론 한두 줄>

**Suggested fix** (`<file>:<line>`):

    - <vulnerable code>
    + <fixed code>
```
> **한국어 (근본원인·한계·수정)**: <번역>

---

# B. WPSCAN

```
Title
<Plugin> <= <version> - <타입> via <엔드포인트>
```
```
Vulnerability type
<enum: NO AUTHORISATION | INCORRECT AUTHORISATION | SENSITIVE DATA DISCLOSURE | SQLI | XSS | …>
```
```
Affected plugin(s)
<slug>
```
```
Affected theme(s)
(leave empty - this is a plugin)
```
```
Min Required Access
<Unauthenticated | Subscriber | Contributor | Author | Editor | Admin>
```
```
Published date
(date of your submission)
```
```
Description
<A 절보다 길게 써도 된다. 근본원인 코드 인용 + 영향 버전 + 전제조건 + 실측한 한계 + CVSS +
 중복 아님 근거 + Fix.>
```
> **한국어**: <번역. 타입을 왜 그 enum 으로 골랐는지도 여기 한 줄.>

```
PoC (cURL)
# <각 단계에 무엇을 보는지 주석으로>
<기준선 → 공격 → 판정 명령>
```
```
Reference URLs
https://wordpress.org/plugins/<slug>/
https://plugins.trac.wordpress.org/browser/<slug>/tags/<version>/<file>#L<line>
<관련 CVE 가 있으면 NVD 링크>
```

---

# C. WORDFENCE

```
Type of Software
WordPress Plugin
```
```
Software Name
<표시 이름>
```
```
Software Slug
<slug>
```
```
Affected Version(s)
<= <version>
```
```
Description of Vulnerability
<근본원인 + 누가 무엇을 할 수 있는지 + 중복 아님>
```
```
Vulnerability Type
<그룹형 enum 에서 그대로 — 임팩트 축이 라벨에 박혀 있다>
```
```
Impact Statement
<200자 제한. 한 문장: 주어(권한) + 동작.>
```
```
CWE
CWE-### <name>
```
```
Authentication Level Required
<none | subscriber | contributor | author | editor | shop_manager | administrator>
```
```
References to Affected Code
https://plugins.trac.wordpress.org/browser/<slug>/tags/<version>/<file>#L<line>
```
```
References
https://wordpress.org/plugins/<slug>/
```
<!-- ⚠ Wordfence PoC 본문은 두 파트만 (POC_FORMAT §3-3, 사용자 지시 2026-09-16 · 2026-09-19):
     (1) ## Steps to Reproduce — Prerequisites + 번호 매긴 재현 순서(Step 0~3, 각 단계에 curl/명령어 + 기대 출력)
     (2) ## Automated PoC Script (poc.py) — poc.py 전체 코드를 ```python 펜스로 그대로.
     버전·CWE·CVSS·권한 등 다른 폼필드에서 이미 입력하는 값은 여기 중복하지 않는다. TARGET 을 사이트 호스트로.
     이 두-파트 구조가 그대로 Wordfence 필수 영상의 촬영 대본이 된다(§3-3 🎥 8장면). -->
```
Proof of Concept  [type: script:python]
## Steps to Reproduce

**Prerequisites:**
- <플러그인> <버전> installed and active <+ 의존 플러그인 / 필요한 기본설정>
- <전제조건이 없으면 "none (default install)">

**0. Setup** (admin, not part of the attack — 없으면 이 단계 생략):

    <셋업 명령 (예: 카나리 파일 생성 / 시드). 그 다음 존재 확인 curl>

**1. Baseline** — a bogus/benign request shows WordPress's normal behavior (proves the difference below is the finding):

    curl -s -o /dev/null -w "%{http_code} %{time_total}s\n" -X POST "http://TARGET/wp-admin/admin-ajax.php" --data "action=rt_bogus"
    # -> <expected>

**2. Attack** — the remote attacker's request (미인증: 쿠키/nonce 없음 / 인증: `-b` 로 세션):

    <실제 공격 curl (미인증이면 쿠키 없이)>
    # -> <expected: HTTP status + 증거 (반사/저장/시간지연/유출된 값)>

**3. Verify** — 판정은 응답이 아니라 남은 상태/대조군으로(§E-2):

    <상태 확인 or 대조군 curl>
    # -> <before -> after, 또는 control 은 실패>

## Automated PoC Script (poc.py)

```python
<poc.py 전체 코드를 그대로 붙여넣는다>
```
```
```
Environment / configuration
<WP/PHP/MySQL/테마 버전, 활성 플러그인>

Required to trigger: <트리거에 반드시 필요한 것만>

Set for realism only (not required to trigger): <구분해서 적는다>
```
> **한국어 (환경)**: <번역. 트리거 필수와 realism 용을 반드시 구분.>
