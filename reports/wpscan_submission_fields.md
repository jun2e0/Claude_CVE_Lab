# WPScan submission — field-by-field paste text (https://wpscan.com/submit/)

> ✅ **Good fit.** WPScan's form accepts `SSRF` as a vulnerability type and `Contributor`
> as Min Required Access, and has an "I would like to request a CVE" option (WPScan is a
> CNA). Unlike Patchstack's bounty scope, this Contributor-level SSRF is in scope here.
>
> Note: submitted details (except your email) are published on wpscan.com once processed.
> WPScan coordinates disclosure — still tick "I have notified the vendor" only if true, and
> withhold any separate public write-up until a fix/grace period per policy.

The form is at https://wpscan.com/submit/ (no account required). Fields below.

---

## Your Details

- **Submitter name:** [your name or handle]
- **I am the original researcher:** ☑ (if true)
- **Researcher name:** [your name or handle]
- **Submitter email:** [your email — not made public]
- **Submitter website / Twitter:** (optional)

## Vulnerability Details

**Title**
```
LA-Studio Element Kit for Elementor <= 1.6.2 - Contributor+ Server-Side Request Forgery (SSRF)
```

**Vulnerability type** (dropdown)
```
SSRF
```

**Affected plugin(s)**
```
lastudio-element-kit
```

**Min Required Access** (dropdown)
```
Contributor
```

**Published date**
```
[intended public-disclosure date, or submission date]
```

**Description**
```
The "screenshots" module of LA-Studio Element Kit for Elementor (<= 1.6.2) registers a URL
proxy that runs in the module constructor on front-end requests. When the request contains
`screenshot_proxy` and a valid `screenshot-proxy` nonce, the plugin fetches the
attacker-supplied `href` URL server-side with wp_remote_get() and returns the upstream
response body (with the upstream Content-Type reflected).

The URL is not validated against any allowlist, the SSRF-unsafe wp_remote_get() is used
instead of wp_safe_remote_get() (so loopback and internal IPs such as 169.254.169.254 are
reachable), and there is no capability check at the sink — only a nonce. Any user who can
edit a post (Contributor+) can obtain the nonce via the Elementor screenshot render mode and
use it to make the server issue arbitrary GET requests to internal or external hosts and read
the responses (a full read-SSRF / open proxy).

Vulnerable file: includes/modules/screenshots/module.php
- is_screenshot_proxy_mode(): checks only wp_verify_nonce($_GET['nonce'], 'screenshot-proxy').
- get_proxy_data($url): $response = wp_remote_get($url); header('content-type: '.$content_type);
  return wp_remote_retrieve_body($response);

Privilege boundary: the screenshot-proxy nonce is emitted only by
Render_Mode_Screenshot::prepare_render(), which Elementor's Render_Mode_Manager runs only
after get_permissions_callback() -> Document::is_editable_by_current_user() ->
current_user_can(edit_capability). No lower-privileged/anonymous path exposes the nonce, so
the minimum required role is Contributor.
```

**PoC** (WPScan asks for a cURL command / raw request / minimal PoC)
```
Preconditions: Elementor + LA-Studio Element Kit <= 1.6.2 active; a Contributor account.

Step 1 — obtain a `screenshot-proxy` nonce:
Log in as the Contributor, open a post you can edit in the Elementor screenshot render mode,
and read ElementorScreenshotConfig.nonce from the page HTML (this is a valid `screenshot-proxy`
nonce for your session; WordPress nonces are not resource-bound and last ~12-24h).

Step 2 — trigger the SSRF (GET, with your authenticated cookies):

curl -s -b "wordpress_logged_in_XXXX=<your_cookie>" \
  "https://TARGET/?screenshot_proxy=1&nonce=NONCE&href=http://169.254.169.254/latest/meta-data/"

The response body is the content of the internal URL, fetched by the WordPress server and
reflected back — confirming SSRF with response disclosure. Substituting href with any
internal host (e.g. an internal admin panel or metadata endpoint) returns that host's
response.

Lab verification: with href pointed at an internal-only host that has no published port
(unreachable directly from the browser), the internal content was returned through WordPress,
and a server-side callback listener recorded the outbound request originating from the WP
server. Verified against the actual plugin (1.6.2).
```

**Reference URLs**
```
https://wordpress.org/plugins/lastudio-element-kit/
https://cwe.mitre.org/data/definitions/918.html
https://developer.wordpress.org/reference/functions/wp_safe_remote_get/
```

**Checkboxes**
- ☑ I would like to request a CVE
- ☑ I have notified the vendor  ← only if you actually notified LA-Studio first
- ☑ agree to submission terms

**(Optional) Supporting images / Video URLs**
```
Attach a screen recording of the internal-only host being returned through the proxy, if desired.
```

---

## Extra context to have ready (not separate fields)

- CWE-918 (Server-Side Request Forgery)
- CVSS 3.1: 6.4 (Medium) — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N
  (7.7 High with C:H where cloud metadata / internal secrets are reachable)
- Suggested fix: validate with wp_http_validate_url(), switch to wp_safe_remote_get(), add a
  capability check at the sink, and stop reflecting the upstream Content-Type.

## Notes
- WPScan publishes the submission (minus your email) after processing and coordinates the CVE.
- "I have notified the vendor": if you want to notify LA-Studio first (recommended), do that,
  then submit; otherwise WPScan's process handles coordination.
