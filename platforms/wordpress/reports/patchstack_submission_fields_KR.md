# Patchstack 제출 — 필드별 정리 (한글 검토용)

> ⚠️ **실제 제출은 영어로 하세요.** Patchstack 리뷰어는 국제팀이라 한글 리포트는 거부/보류될 수 있습니다.
> 이 문서는 **내용을 한글로 이해·검토**하기 위한 것이고, 실제 폼에 붙여넣을 **영어 원문은
> `patchstack_submission_fields.md`** 를 사용하세요.

---

## ⚠️ 제출 전 스코프 경고 (먼저 읽기)

2026-06-01 시행 Patchstack Bug Bounty 규칙 기준, 이 발견은 **표준 바운티 범위 밖**일 가능성이 높습니다:

- **SSRF는 "인정 취약점 유형" 목록에 없음** (blind SSRF는 명시적으로 거부).
- **Pre-requisite가 Contributor** → 표준 프로그램은 Unauthenticated / Subscriber / Customer 만 인정.
- 규칙에 명백히 안 맞는 리포트는 **자동 1주 밴** 대상.

**예외:** 해당 플러그인이 Patchstack **mVDP 스코프**에 있으면 Contributor 건도 *공개(disclosure) 목적*으로 접수 가능(바운티 XP 없음). 먼저 mVDP/VDP 디렉터리에서 `lastudio-element-kit` 포함 여부를 확인하세요.
**대안:** WPScan 제출 · 벤더(LA-Studio) 직접 통지 · MITRE 직접 CVE 요청.

폼은 필드별 개별 입력입니다. 아래 값을 해당 필드에 그대로 넣으세요.

---

## 제출자 정보 (Submitter info)

**제출자 이름/별칭 (Submitter name or alias)**
```
[본인 이름 또는 핸들 직접 입력]
```

**연락 이메일 (Contact e-mail)**
```
[본인 이메일 직접 입력]
```

**웹사이트 (Website, 선택)**
```
(비워두거나 본인 사이트)
```

## 대상 정보 (Submission info)

**컴포넌트 유형 (Component type)** (드롭다운)
```
WordPress plugin
```

**대상 컴포넌트 (Affected component)**
```
LA-Studio Element Kit for Elementor
```

**컴포넌트 슬러그 (Component slug)**
```
lastudio-element-kit
```

**컴포넌트 링크 (Component link)**
```
https://wordpress.org/plugins/lastudio-element-kit/
```

**접두사 (Prefix)** (드롭다운)
```
≤ (이하)
```

**영향 버전 (Affected version(s))**
```
1.6.2
```

## 취약점 정보 (Vulnerability info)

**최소 필요 권한 (Pre-requisite)** (드롭다운 — 재현에 필요한 최소 롤)
```
Contributor
```
> ⚠️ 표준 바운티 범위 밖 — mVDP 경로에서만 유효.

**OWASP 2021 분류 (Class)** (드롭다운)
```
A10:2021 – Server-Side Request Forgery (SSRF)
```

**OWASP 2021 유형 (Type)** (드롭다운 — A10 하위 SSRF 선택)
```
Server-Side Request Forgery (SSRF)
```

**취약점 설명 (Vulnerability description)** — 1~2문장으로 짧게

> 폼 안내: "Describe the problem in one or two sentences" → 아래 영어 문장만 넣습니다. (한글은 이해용)

폼에 넣을 영어(짧은 버전):
```
The screenshots module of LA-Studio Element Kit for Elementor (<= 1.6.2) fetches a
user-supplied URL server-side via wp_remote_get() with no URL validation and only a nonce
check (no capability check), letting an authenticated Contributor perform SSRF with response
disclosure against internal or external hosts.
```

한글 뜻(이해용):
> LA-Studio Element Kit for Elementor(≤1.6.2)의 스크린샷 모듈이 사용자 입력 URL을 서버 측
> `wp_remote_get()`으로 가져오는데, URL 검증이 없고 nonce만 검사(권한 검사 없음)하므로,
> 인증된 Contributor가 내부/외부 호스트로 응답 노출형 SSRF를 수행할 수 있다.

**재현 방법 (How to reproduce)** (Markdown 지원 — 길어도 됨)

폼에 넣을 영어:
```
Preconditions: WordPress with Elementor and LA-Studio Element Kit <= 1.6.2 active; an
account with `edit_posts` (Contributor or higher).

1. As the Contributor, open a post you can edit in the Elementor screenshot render mode and
   read `ElementorScreenshotConfig.nonce` from the page source — a valid `screenshot-proxy`
   nonce for your session (WordPress nonces are not resource-bound; ~12–24h lifetime).

2. Send the following request while authenticated (include your session cookies):

       GET /?screenshot_proxy=1&nonce=<NONCE>&href=http://169.254.169.254/latest/meta-data/ HTTP/1.1
       Host: <target>
       Cookie: <your logged-in WordPress cookies>

3. The server performs wp_remote_get() against the supplied internal URL and returns the
   upstream response body in the HTTP response (upstream Content-Type reflected), confirming
   SSRF with response disclosure.

Lab verification: pointing `href` at an internal-only host (no published port, unreachable
from the browser) returned that host's content through WordPress, and a server-side callback
listener recorded the outbound request originating from the WordPress server. Verified against
the actual plugin.
```

한글 뜻(이해용):
> 전제: Elementor + LA-Studio Element Kit ≤1.6.2 활성화, `edit_posts` 계정(Contributor 이상).
> 1) 편집 가능한 글을 스크린샷 렌더 모드로 열어 페이지 소스의 `ElementorScreenshotConfig.nonce` 획득
>    (세션 nonce, 유효기간 ~12~24h). 2) 세션 쿠키 포함해
>    `GET /?screenshot_proxy=1&nonce=<NONCE>&href=http://169.254.169.254/latest/meta-data/` 요청.
> 3) 서버가 내부 URL을 가져와 응답 본문을 돌려줌 → 응답 노출형 SSRF 확인. 랩에서 내부 전용 호스트로
>    검증(브라우저 접근 불가 자원을 SSRF로 읽음 + 콜백 리스너에 서버발 요청 기록).

## 추가 (Additional) — 근본원인·권한경계·CVSS·패치는 여기에

폼에 넣을 영어:
```
Vulnerable file: includes/modules/screenshots/module.php

- __construct() (runs on front-end requests) routes the request into the proxy:
      if ( $this->is_screenshot_proxy_mode( $_GET ) ) {
          echo $this->get_proxy_data( $_GET['href'] );
          die;
      }
- is_screenshot_proxy_mode() gate checks ONLY the nonce, no capability:
      if ( ! wp_verify_nonce( $query_params['nonce'], self::SCREENSHOT_PROXY_NONCE_ACTION ) ) { ... }
- get_proxy_data() is the SSRF sink (no allowlist, uses the unsafe wp_remote_get):
      $response = wp_remote_get( $url );
      header( 'content-type: ' . $content_type );      // reflects upstream content-type
      return wp_remote_retrieve_body( $response );      // reflects upstream body

Privilege boundary (why Contributor, not unauthenticated):
The `screenshot-proxy` nonce is emitted only by Render_Mode_Screenshot::prepare_render()
(ElementorScreenshotConfig inline script), which Elementor's Render_Mode_Manager runs only
after get_permissions_callback() -> Document::is_editable_by_current_user() ->
current_user_can(edit_capability). A full plugin + Elementor-core review found no
lower-privileged/anonymous path exposing this nonce (not stored in options/usermeta/
transients; not returned by any AJAX/REST endpoint). A Contributor can mint one nonce by
editing their own draft and reuse it against arbitrary URLs for the nonce lifetime.

CWE: CWE-918 (Server-Side Request Forgery)
CVSS 3.1: 6.4 (Medium) — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N
  (rises to 7.7 High with C:H where a cloud metadata service / internal secret endpoint is reachable)

Suggested remediation (get_proxy_data()):
- Validate before fetching and reject internal/loopback: if ( ! wp_http_validate_url($url) ) { return ''; }
- Use the SSRF-aware variant: $response = wp_safe_remote_get( $url );
- Add a capability check at the sink (e.g. current_user_can('edit_posts')), stop reflecting the
  upstream Content-Type verbatim, and consider an outbound host allowlist.

References:
- https://cwe.mitre.org/data/definitions/918.html
- https://developer.wordpress.org/reference/functions/wp_safe_remote_get/
```

한글 요점(이해용):
> - 취약 파일: `includes/modules/screenshots/module.php`
> - 흐름: `__construct()`가 `$_GET['href']`를 `get_proxy_data()`로 넘겨 `echo`
> - 관문 `is_screenshot_proxy_mode()`는 **nonce만** 검사(권한 검사 없음)
> - sink `get_proxy_data()`는 **검증 없는 `wp_remote_get()`** (safe 버전 아님) → 내부망 도달
> - 권한 경계: nonce는 렌더 모드(`is_editable_by_current_user` = `edit_posts`)에서만 출력 → Contributor 필요, 익명 아님
> - CWE-918 / CVSS 6.4(Medium), 메타데이터 도달 환경이면 7.7(High)
> - 패치: `wp_http_validate_url` 검증 + `wp_safe_remote_get` + sink 권한검사

**파일 첨부 (Upload or drop files, 선택)**
```
(선택) PoC 영상이나 소스 발췌 첨부 가능. 무료 배포판이라 프리미엄 아카이브 첨부 불필요.
```

---

## 제출 전 체크리스트
- [ ] `lastudio-element-kit`가 Patchstack **mVDP/VDP 스코프**에 있는지 확인 (없으면 표준 바운티에서 거부/밴 위험)
- [ ] 없으면 → **WPScan**(security@wpscan.com) / **벤더 직접**(WordPress.org 지원포럼·LA-Studio) / **MITRE 직접 CVE**로 전환
- [ ] 제출자 이름/이메일 채우기
- [ ] **실제 폼에는 영어 원문(`patchstack_submission_fields.md`) 붙여넣기**
- [ ] 공개 PoC는 벤더 패치 또는 ~90일 유예 후
