# Vulnerability Scan Report — `ultimate-bootstrap-elements-for-elementor` v1.5.3

- Generated: 2026-07-23 04:11:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2cdf096164cda730c45401b6ab7a6ab383351542da07ec1282e4fc2be29b4b99`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/ajax.class.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ube_result_search_box`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_search_result_callback() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/dynamic-content/module.class.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ube_dynamic_content`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax process_handler_request() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `inc/form-handler.class.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/form-handler.class.php
+++ b/inc/form-handler.class.php
@@ -38 +38 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_POST['_wp_http_referer'], home_url() ) )
         wp_redirect($_POST['_wp_http_referer']);
```

### ⚫ OPEN_REDIRECT — `inc/form-handler.class.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/form-handler.class.php
+++ b/inc/form-handler.class.php
@@ -54 +54 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_POST['_wp_http_referer'], home_url() ) )
         wp_redirect($_POST['_wp_http_referer']);
```

---

```
======================================
Round Summary

Target:          ultimate-bootstrap-elements-for-elementor
Version:         1.5.3
Finding:         broken_access_control via unauth-ajax:ube_result_search_box
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      ube_result_search_box -> get_search_result_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
