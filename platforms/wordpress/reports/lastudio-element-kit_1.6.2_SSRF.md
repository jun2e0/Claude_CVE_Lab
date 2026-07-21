# Finding: Server-Side Request Forgery (SSRF) — LA-Studio Element Kit for Elementor

> **INTERNAL RESEARCH RECORD — responsible disclosure pending. Do NOT publish externally.**
> Per CLAUDE.md: notify the developer / a CNA (WPScan, Patchstack) first; no public PoC until a
> patch ships or a reasonable grace period (~90 days) passes.

| | |
|---|---|
| Target | `lastudio-element-kit` (LA-Studio Element Kit for Elementor) |
| Version | 1.6.2 (latest at time of test) |
| Class | SSRF (CWE-918) + response reflection |
| File | `includes/modules/screenshots/module.php` |
| Sink | `wp_remote_get()` on attacker-controlled URL, body echoed |
| Gating | requires a valid `screenshot-proxy` WordPress nonce |
| Est. severity | Medium (authenticated); revisit if nonce proves anonymously reachable |
| Status | **CONFIRMED** — static (both engines + manual) AND dynamic PoC on local target |

## Dynamic confirmation (engine 3)

Proven against the local Docker target with `poc/lastudio_ssrf_poc.py`:

- Logged in as an authenticated user, obtained an in-session `screenshot-proxy` nonce
  (mirrors what lastudio hands to Contributor+ users via the screenshot render mode; a
  throwaway MU-plugin was used only to mint the same in-session nonce, then removed).
- Sent `GET /?screenshot_proxy=1&nonce=<nonce>&href=http://host.docker.internal:<port>/<token>`.
- **The WP server made the outbound request to our listener (callback hit) → SSRF proven.**
- The upstream response body was reflected back in the HTTP response (`ok`) → read-SSRF / open proxy.

Result: `http=200`, `listener_hit=True`, `body reflected=True`. Recorded to
`knowledge/findings.json` as status **Confirmed**.

## Root cause

`module.php` constructor (runs when the screenshots module loads):

```php
public function __construct() {
    parent::__construct();
    if ( $this->is_screenshot_proxy_mode( $_GET ) ) {
        echo $this->get_proxy_data( $_GET['href'] );   // <-- fetch + echo
        die;
    }
    ...
}

protected function is_screenshot_proxy_mode( array $query_params ) {
    $is_proxy = isset( $query_params['screenshot_proxy'] );
    if ( $is_proxy ) {
        if ( ! wp_verify_nonce( $query_params['nonce'], self::SCREENSHOT_PROXY_NONCE_ACTION ) ) { // 'screenshot-proxy'
            throw new \Requests_Exception_HTTP_403();
        }
        if ( ! $query_params['href'] ) { throw new \Requests_Exception_HTTP_400(); }
    }
    return $is_proxy;
}

public function get_proxy_data( $url ) {
    $response = wp_remote_get( mb_convert_encoding($url, 'ISO-8859-1', 'UTF-8') ); // no scheme/host allowlist
    if ( is_wp_error( $response ) ) return '';
    $content_type = wp_remote_retrieve_headers( $response )->offsetGet( 'content-type' );
    header( 'content-type: ' . $content_type );      // reflects upstream content-type
    return wp_remote_retrieve_body( $response );      // reflects upstream body
}
```

The `href` request parameter flows unvalidated into `wp_remote_get()`. There is:
- **no URL allowlist / scheme check** (so `http://127.0.0.1`, `http://169.254.169.254/…`, internal hosts are all reachable),
- **no `wp_http_validate_url()` / `wp_safe_remote_get()`** (the "safe" variant that blocks internal IPs is NOT used),
- **no capability check** at the sink — only a nonce.

The upstream **response body and Content-Type are returned to the requester**, making this a full read-SSRF / open proxy (not blind).

## Reachability / who can exploit

- The proxy branch executes in the module constructor on a normal request carrying
  `?screenshot_proxy=1&nonce=<valid>&href=<url>` — no admin-ajax/REST route needed.
- The only barrier is a valid `wp_create_nonce('screenshot-proxy')`. That nonce is emitted in
  `render-mode-screenshot.php:115` inside the `ElementorScreenshotConfig` inline script, which is
  produced by Elementor's **screenshot render mode** (gated by post-edit permission).
- Therefore the practical attacker is an **authenticated user with edit access (Contributor+)**
  who harvests the nonce from the screenshot render mode, then reuses it (WP nonces are not
  bound to a resource and live ~12–24h) to fetch arbitrary URLs.

### Privilege boundary — investigated, NOT unauthenticated

Traced the only emission of the `screenshot-proxy` nonce end-to-end:

- Emitted solely in `Render_Mode_Screenshot::prepare_render()` (`render-mode-screenshot.php:122`,
  `wp_add_inline_script('ElementorScreenshotConfig', …)`).
- Elementor's `Render_Mode_Manager::add_current_actions()` calls `prepare_render()` **only after**
  `get_permissions_callback()` returns true. The screenshot mode does not override it, so it uses
  `Render_Mode_Base::get_permissions_callback()` → `Document::is_editable_by_current_user()` →
  `current_user_can( edit_capability )` + `User::is_current_user_can_edit( $post_id )`
  (`core/base/document.php:666`). Activation additionally requires a valid `render_mode_nonce`
  (action `render_mode_{post_id}`), which is itself session-bound.
- Sweep of the whole plugin (PHP + JS assets) and Elementor core: the `screenshot-proxy` action
  string appears only at the constant, the verify (sink), and the create (render mode). It is
  **not** persisted in any option/usermeta/transient, not returned by any AJAX/REST endpoint, and
  Elementor core does not mint an interchangeable `screenshot-proxy` nonce.

**Conclusion:** the nonce reaches only users who can edit a post (**Contributor and above**;
Subscribers and anonymous users cannot obtain it). This is a genuine **authenticated SSRF**, not
unauthenticated. Note the practical floor is low: a Contributor need only edit *their own* draft to
mint one `screenshot-proxy` nonce, then use it against arbitrary URLs for the nonce lifetime.

## Impact

- Reach internal-only services and cloud metadata (e.g. `http://169.254.169.254/latest/meta-data/`).
- Internal port scanning / service fingerprinting; response body is returned.
- Potential secret exfiltration from internal HTTP endpoints.

## Reproduction (local Docker only)

1. Install Elementor + this plugin on the local target; create an Elementor page.
2. As an editor, open the page in screenshot render mode; read `ElementorScreenshotConfig.nonce`.
3. Request:
   `GET /?screenshot_proxy=1&nonce=<nonce>&href=http://<internal-host>/` while logged in.
4. Observe the internal response returned in the body (confirm via a local callback listener that
   the WP server made the outbound request).

*(Dynamic confirmation against the local target is the next step; see verify_dynamic harness.)*

## Suggested patch (diff-style)

```diff
--- a/includes/modules/screenshots/module.php
+++ b/includes/modules/screenshots/module.php
@@ get_proxy_data()
-    $response = wp_remote_get( mb_convert_encoding($url, 'ISO-8859-1', 'UTF-8') );
+    // 1) enforce an allowlist / validate the URL is external+http(s) and not an internal IP
+    $url = mb_convert_encoding( $url, 'ISO-8859-1', 'UTF-8' );
+    if ( ! wp_http_validate_url( $url ) ) {
+        return '';
+    }
+    // 2) use the SSRF-aware "safe" variant which blocks internal/loopback hosts
+    $response = wp_safe_remote_get( $url );
```

Additionally: restrict the proxy to a capability (`current_user_can('edit_posts')`) at the sink, and
constrain the returned Content-Type instead of reflecting the upstream one verbatim.

## Disclosure checklist (CLAUDE.md)

- [ ] Notify developer (LA-Studio / WordPress.org plugin page)
- [ ] Report to WPScan / Patchstack CNA
- [ ] Hold public PoC until patch or ~90-day grace
