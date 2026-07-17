# Patchstack submission — field-by-field paste text (patchstack.com/database/report)

> ⚠️ **Scope check before submitting.** Under Patchstack's Bug Bounty rules (effective
> 2026-06-01) this finding is likely **out of the standard program**:
> - SSRF is not in the accepted vulnerability-type list (blind SSRF is explicitly rejected).
> - Pre-requisite is **Contributor** → the standard program only accepts Unauthenticated /
>   Subscriber / Customer.
> - Reports that clearly don't meet the rules trigger an automatic 1-week ban.
>
> Exception: if the plugin is in Patchstack's **mVDP** scope, a Contributor-level report is
> accepted for *disclosure* (no bounty XP). Check the mVDP/VDP directory for
> `lastudio-element-kit` first. Alternatives: WPScan, direct vendor disclosure, MITRE CVE.

The form takes each field separately. Paste each value into the matching field.

---

## Submitter info

**Submitter name or alias**
```
[your name or handle]
```

**Contact e-mail**
```
[your email]
```

**Website** (optional)
```
(leave blank or your site)
```

## Submission info

**Component type** (dropdown)
```
WordPress plugin
```

**Affected component**
```
LA-Studio Element Kit for Elementor
```

**Component slug**
```
lastudio-element-kit
```

**Component link**
```
https://wordpress.org/plugins/lastudio-element-kit/
```

**Prefix** (dropdown)
```
≤ (Less than or equal)
```

**Affected version(s)**
```
1.6.2
```

## Vulnerability info

**Pre-requisite** (dropdown — lowest role needed)
```
Contributor
```
> ⚠️ Out of scope for the standard bounty; valid only via the mVDP path.

**OWASP 2021: Vulnerability class** (dropdown)
```
A10:2021 – Server-Side Request Forgery (SSRF)
```

**OWASP 2021: Vulnerability type** (dropdown — pick SSRF under A10)
```
Server-Side Request Forgery (SSRF)
```

**Vulnerability description** — keep to 1–2 sentences
```
The screenshots module of LA-Studio Element Kit for Elementor (<= 1.6.2) fetches a
user-supplied URL server-side via wp_remote_get() with no URL validation and only a nonce
check (no capability check), letting an authenticated Contributor perform SSRF with response
disclosure against internal or external hosts.
```

**How to reproduce** (Markdown supported)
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

## Additional

**Additional information** (optional — root cause, privilege boundary, CVSS, fix)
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

**Upload or drop files** (optional)
```
(optional) attach a PoC video or source excerpt. Free plugin — no premium archive needed.
```

---

## Pre-submit checklist
- [ ] Confirm `lastudio-element-kit` is in Patchstack's mVDP/VDP scope (else standard bounty = reject/ban risk)
- [ ] If not → WPScan (security@wpscan.com), or direct vendor (WordPress.org support / LA-Studio), or MITRE CVE request
- [ ] Fill in Submitter name/email
- [ ] Keep public PoC withheld until vendor patch or ~90-day grace
