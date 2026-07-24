# Vulnerability Scan Report — `bdthemes-element-pack-lite` v8.7.14

- Generated: 2026-07-24 14:11:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aaed46f62503b50891b540c114dfd7ff11d971badbfc24f4c54a157489e92b3a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/template-library/editor/server-request/template-library-editor-request.php:111` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/template-library/editor/server-request/template-library-editor-request.php
+++ b/includes/template-library/editor/server-request/template-library-editor-request.php
@@ -111 +111 @@
+        // FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         isset($_REQUEST['tab']) || exit();
```

### 🔵 XSS — `includes/template-library/editor/manager/api.php:134` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/template-library/editor/manager/api.php
+++ b/includes/template-library/editor/manager/api.php
@@ -134 +134 @@
+        // FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         isset($_REQUEST['tab']) || exit();
```

### ⚪ LFI — `includes/twitteroauth/OAuth.php:276` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/twitteroauth/OAuth.php
+++ b/includes/twitteroauth/OAuth.php
@@ -276 +276 @@
+					// FIX: use an allowlist; validate_file($POST_INPUT) and restrict to a known base dir
 					file_get_contents( self::$POST_INPUT )
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/search/module.php:276` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:element_pack_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler element_pack_ajax_search() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['element-pack-site'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/user-register/module.php:165` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:element_pack_ajax_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler element_pack_do_register_user() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ajax-login-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/template-library/template-library.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ep_elementor_demo_importer_data_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_import_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/helper.php:2410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -2410 +2410 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 $url  = wp_remote_request( $market_url );
```

### ⚫ SSRF — `includes/helper.php:2494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -2494 +2494 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 $url  = wp_remote_request( $market_url );
```

---

```
======================================
Round Summary

Target:          bdthemes-element-pack-lite
Version:         8.7.14
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      isset($_REQUEST['tab']) || exit();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
