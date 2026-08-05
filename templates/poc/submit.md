# Submission Pack — <Plugin Name> ≤ <version> · <one-line summary>
### Patchstack + WPScan + Wordfence · English & 한국어 (one document)

<!--
  ⚠ POC_FORMAT.md §3-3 의 골격이다. 섹션 순서는 **A = PATCHSTACK, B = WPSCAN, C = WORDFENCE 로 고정**이다.
  ⚠ 세 섹션 모두 폼의 모든 필드를 빠짐없이 채운다. venue 판단(어디로 낼지)은 위의 VENUE 노트에만 적고,
    그 판단을 이유로 어느 한 섹션의 필수 필드를 비우지 않는다.
  ⚠ 드롭다운 값은 상상해서 쓰지 말고 POC_FORMAT.md §3-3 의 enum 에서 그대로 고른다.
    특히 `Missing Authorization` 은 Patchstack 목록에 **없다** → 일반 미인가는 `Broken Access Control`.
    Wordfence 는 반대로 임팩트 축까지 라벨에 박혀 있다 → `Missing Authorization with <C|I|A> Impact`.
  ⚠ 공개원칙 경고문·"제출 전 체크리스트" 섹션은 넣지 않는다.
-->

> ✅ **CVE due diligence — <performed at source level / search depth>, result recorded (protocol F-3).**
> <NVD 조회 결과. 같은 CWE 충돌 후보가 있으면 그 CVE 를 적고, 옛 버전을 실제로 받아 읽었는지 밝힌다.
>  `probably_new` 는 "이 검색으로는 충돌이 안 걸렸다"는 뜻이지 신규 증명이 아니다 — 그렇게 적는다.>
> **Verdict: `<new | probably_new | incomplete_fix | duplicate>`**
>
> ⚠ **VENUE / 제출처: <WPScan | Patchstack | Wordfence>.**
> **게이트를 순서대로 적고 각 단계의 판정을 남긴다.** "in-scope 목록에 있으니 된다"는 미완성 문장이다 —
> 2026-08-05 까지 이 판정을 두 번 틀렸고, 두 번 다 눈에 먼저 띈 근거로 결론을 냈기 때문이다.
>
> **Patchstack** (§3-3 ①-O): ①설치수(**<100 무조건 탈락**, 100–999 는 CVSS 8.5+만, ≥1,000 통과)
> → ②권한(**미인증·Subscriber·Customer·동급 custom role 만**; Contributor 이상 탈락)
> → ③수용 경로 셋 중 하나(제로데이 22.4 / accepted type+조건 / mVDP)
> → ④**REJECT 절**(가격조작·결제우회·주문 IDOR·재정렬·캐시비움·크론실행·blind SSRF …)
> → ⑤제출 요건(**원격 HTTP PoC 필수, WP-CLI 전용 절차 반려**)
> ⚠ ③을 통과해도 ④에서 떨어진다 — 원문이 *"even if they overlap with an accepted type"*.
>
> **Wordfence** (§3-3 ②③④): ①**설치수 × 취약점 티어**(High Threat ≥25 / stored XSS·SQLi ≥500 /
> 그 외 ≥50,000) → ②PR:H?(**Administrator·Editor·Shop Manager 이름으로 제외**)
> → ③mid-level?(Contributor·Author) → ④Explicitly Out of Scope → ⑤Common False Positive
>
> **WPScan**: 사실상 대부분 받는다. Editor+ 는 **멀티사이트에서 악용 가능해야** 한다(§3-3 하단).
>
> **부풀려 끼워맞추지 말 것.** 어디에도 안 맞으면 안 맞는다고 쓴다.
> 아래 세 섹션은 venue 판정과 무관하게 **전부 완전히 채운다**(사용자가 제출처를 직접 고른다).>

---

## 0. Shared facts / 공통 정보

| Field | Value |
|---|---|
| Component / 대상 | <Display name from wordpress.org> |
| Slug | `<slug>` |
| WordPress.org | https://wordpress.org/plugins/<slug>/ |
| Active installs | <n> (<above/below> Patchstack's 1,000 threshold) |
| Affected / 영향 버전 | ≤ <version> (tested / 검증: <version>) |
| Class / 유형 | <CWE-### Name> (+ CWE-352 CSRF, no nonce either) |
| Access / 권한 요건 | **<Unauthenticated / Subscriber+ / Contributor+>** |
| Precondition / 전제조건 | <없으면 "none". 있으면 그것이 기본 설정인지 아닌지까지 밝힌다.> |
| CVSS 3.1 | **<score> (<severity>)** `AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?` <· floor <score> if ...> |
| File / 파일 | `<file>:<line>` (registration) · `<file>:<line>` (handler) |
| Researcher / 연구자 | *(your name/alias)* · e-mail *(your email — not published)* |

**One-line / 한 줄:** <EN 한 문장> / <KO 한 문장>

---

## 0-1. Root cause / 근본 원인

```php
// <file>:<line>
<registration line>

// <file>:<line>
<handler head, with a comment marking exactly what is missing>
```

**The omission is specific, which is what makes it a defect rather than a design choice.**

| handler | file:line | nonce | capability |
|---|---|---|---|
| `<sibling>` | `<file>:<line>` | ✅ | ✅ |
| **`<vulnerable>`** | **`<file>:<line>`** | ❌ **none** | ❌ **none** |

---

## 0-2. Honest impact bounds / 임팩트 한계 (정직 표기)

Measured, not assumed:

- **Confidentiality:** <무엇이 읽히는가 / 안 읽히면 안 읽힌다고>. `C:?`
- **Integrity:** <무엇이 쓰이는가>. `I:?`
- **Availability:** <무엇이 소모/중단되는가>. `A:?`
- **<안 되는 것>:** <예: no PHP code injection — verified in source AND by writing a hostile value and reading it back>
- **CSRF (CWE-352):** <nonce 도 없으면 cross-site 로도 트리거된다는 점>
- **Escalation pass (protocol §I):** <무엇을 시도했고 무엇이 안 됐는지. 안 올랐으면 "안 올랐다"고 적는다.>

---

# A. PATCHSTACK — English

```
Component type
Plugin
```
```
Affected component
<Display name>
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
```
Pre-requisite
<Unauthenticated | Subscriber | Customer | Custom role>
```
```
OWASP 2021: Vulnerability class
<one of the 10, e.g. A1: Broken Access Control>
```
```
OWASP 2021: Vulnerability type
<one of the 42, e.g. Broken Access Control / Cross Site Scripting (XSS) / Settings Change>
```
```
Vulnerability title
<Plugin> <= <version> - <what an attacker of role X can do>
```
```
Vulnerability description
<1-2 sentences. What is registered, what is missing, what the attacker achieves.>
```
```
How to reproduce
Preconditions: <...>. An account at the lowest role, <role>, is required - nothing more.

1. Confirm the endpoint is NOT public / establish the baseline refusal:
     curl -i -X POST 'https://<site>/wp-admin/admin-ajax.php' --data 'action=<action>'
   Expected: HTTP 400 with body "0".

2. <The attack, with the exact request and NO nonce field of any kind.>
   Expected: <exact response>.

3. Judge by persisted state, not by the response:
     <wp option get ... / wp post list ... / grep ...>
   Expected: <before> -> <after>.

Lab verification: <what was actually run locally, with the observed values>.
```
```
Additional information
Root cause: <file:line facts>.

The omission is specific: <sibling handler that does check>.

Impact, stated conservatively: <C/I/A one by one, including what does NOT work>.

CWE-###. CVSS 3.1 <score> <vector>.

Suggested fix: <the exact lines to add, matching the pattern the plugin already uses elsewhere>.

CVE due diligence: <what was searched, what was downloaded and read, and the verdict>.
```
```
Checkboxes
[x] I confirm this vulnerability has not been publicly disclosed
[x] I agree to the coordinated disclosure policy
```

# A′. PATCHSTACK — 한국어 설명

| 폼 필드 | 제출할 값 (영어로 제출) |
|---|---|
| Component type | `Plugin` |
| Affected component | `<Display name>` |
| Component slug | `<slug>` |
| Component link | `https://wordpress.org/plugins/<slug>/` |
| Prefix | `<=` |
| Affected version(s) | `<version>` |
| Pre-requisite | `<...>` (폼에서 선택 가능한 4개 중 하나 ✓) |
| OWASP class | `<...>` |
| OWASP type | `<...>` |

**무엇이 문제인가.** <한글 설명 + file:line>

**재현.** ① <기준선> ② <공격> ③ **상태로 판정**: <before → after>

**임팩트는 정직하게.** <C/I/A + 안 되는 것>

---

# B. WPSCAN — English

```
Title
<Plugin> <= <version> - <Role>+ <Vuln class> (No Nonce, No Capability) on <action> <what it does>
```
```
Vulnerability type
<one of the WPScan enum, e.g. NO AUTHORISATION / XSS / SQLI / TRAVERSAL / IDOR>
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
<Full prose: registration, missing guards, the sibling that does check, effects stated
conservatively, the affected version, and what was tested locally. WPScan has no separate
"Affected version" field, so the version goes in the title and here.>
```
```
PoC (cURL)
# Step 1 - baseline refusal, so the difference below is the finding.
curl -i -X POST 'https://<site>/wp-admin/admin-ajax.php' --data 'action=<bogus>'
# Expected: HTTP/1.1 400 ... 0

# Step 2 - the attack, with NO nonce field of any kind.
curl -i -X POST 'https://<site>/wp-admin/admin-ajax.php' \
     -H 'Cookie: wordpress_logged_in_<hash>=<cookie>' \
     --data 'action=<action>'
# Expected: <exact response>

# Step 3 - judge by persisted state, not by the response body.
<state command>    # <before> -> <after>
```
```
Reference URLs
https://wordpress.org/plugins/<slug>/
https://plugins.trac.wordpress.org/browser/<slug>/trunk/<file>
```
```
Checkboxes
[x] I have verified this issue on the latest version
[x] I agree to the WPScan disclosure policy
```

# B′. WPSCAN — 한국어 설명

| 폼 필드 | 제출할 값 |
|---|---|
| Title | 위 영문 제목 |
| Vulnerability type | `<...>` |
| Affected plugin(s) | `<slug>` |
| Affected theme(s) | 비움 |
| Min Required Access | `<...>` |

**설명 요약.** <한글 요약 + file:line>

**PoC.** ① <기준선> ② <공격> ③ **상태로 판정**

**임팩트(부풀리지 않음).** <C/I/A 와 한계>

---

# C. WORDFENCE — English

```
Type of Software
WordPress Plugin
```
<!-- ⚠ Type of Software 를 고르면 아래 세 칸이 조건부로 나타난다(셋 다 필수). -->
```
Software Name
<Display name from wordpress.org>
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
<What is registered, what guard is missing, what the attacker of role X achieves, and what the
 terminal write/read actually is. Lead with the HEAVIEST consequence — Wordfence treats
 "missing authorization without a consequential C/I/A impact" and "dismissing notices" as false
 positives, so a trivial write must not be the headline.>
```
```
Vulnerability Type
<one of the Wordfence enum in POC_FORMAT.md §3-3-7. The impact axis is part of the label:
 e.g. Missing Authorization with Integrity Impact / Stored Cross-Site Scripting (XSS)>
```
```
Impact Statement
<ONE sentence, 200 characters max, "<who> can <do what>". No rationale, no CVSS.>
```
```
Common Weakness (CWE) Type
CWE-### <name>
```
```
Authentication Level Required
<administrator | editor | author | contributor | shop_manager | subscriber | custom | none>
```
```
References to Affected Code
https://plugins.trac.wordpress.org/browser/<slug>/tags/<version>/<file>#L<line>
```
```
References
https://wordpress.org/plugins/<slug>/
```
```
Contributing Researchers
(only others who contributed — you are already the submitter)
```
```
Proof of Concept  [type: script:python | script:php | url | text]
<PASTED TEXT, not a file attachment. Pick the type, then paste poc.py in full (it already carries
 the baseline and the control, which is what defeats their false-positive rules), or the exact
 curl/steps. Same content as the WPScan PoC block.>
```
```
Video Demonstration  [REQUIRED file attachment, <= 250 MiB]
<filename.mp4 — the 8 beats from POC_FORMAT.md §3-3-7:
 (1) version  (2) attacker's role really is low  (3) BEFORE state  (4) baseline refusal
 (5) logged-out refusal  (6) attack succeeds  (7) control fails  (8) AFTER state, same command as (3).
 Capture state WITHOUT going through the plugin's own output path.>
```
```
Environment / configuration used to replicate  [REQUIRED]
Stack (READ from the running lab - never guessed; these are checkable claims)
  WordPress   <wp core version>
  PHP         <PHP_VERSION>  (<web server -v>)
  MySQL       <SELECT VERSION()>
  Theme       <active theme + version>
  Plugins     <the target ONLY, if that is true - say so explicitly>
  Host        local Docker lab owned by the reporter; no third-party system was touched.

Accounts
  <role used for the attack, with the capability check that proves it is low-privileged>

Plugin settings
  REQUIRED to trigger:      <the honest minimum - "none" if none>
  Set in the lab, NOT required: <anything you configured for realism; label it so the reviewer
                                 does not think it is a precondition>

Note for the reviewer
  <any way the plugin can make its own state LOOK different from what it is - output filters,
   caches, transients - and the command that bypasses it>
```
```
Have you requested a CVE from another CNA for this vulnerability?
<Yes | No>
```
```
Have you reported this to another vendor, other than the software vendor?
<Yes | No — answer honestly if it has already gone to Patchstack/WPScan>
```

# C′. WORDFENCE — 한국어 설명

| 폼 필드 | 제출할 값 (영어로 제출) |
|---|---|
| Type of Software | `WordPress Plugin` |
| Software Name | `<Display name>` |
| Software Slug | `<slug>` |
| Affected Version(s) | `<= <version>` |
| Vulnerability Type | `<...>` |
| Impact Statement | `<한 문장, 200자 이내>` |
| CWE | `CWE-###` |
| Authentication Level Required | `<...>` |
| PoC 타입 | `<script:python 등>` — **붙여넣기**(첨부 아님) |
| Video Demonstration | **필수 첨부** `<filename>.mp4` (≤250MiB) |
| Environment / configuration | **필수** — WP·PHP·MySQL 버전 **실측값** |
| CVE from another CNA? | `<Yes/No>` |
| Reported to another vendor? | `<Yes/No>` |

**스코프 확인 (제출 전 필수).**
- Contributor·Author 필요 → **Wordfence 접수 불가**(mid-level auth 명시 제외).
- CVSS 3.1 **4.0 미만** → 접수 불가.
- 미인가 건이면: nonce 가 저권한자에게 **노출되는지**를 앞에 쓴다. 노출되면 Wordfence 의 대표 오탐
  조항("valid nonce protects the action **and** the nonce is not exposed to lower-privileged users")에
  **걸리지 않는다** — 그 한 줄이 리포트의 승부처다.

**설명 요약.** <한글 요약 + file:line + 가장 무거운 결과부터>
