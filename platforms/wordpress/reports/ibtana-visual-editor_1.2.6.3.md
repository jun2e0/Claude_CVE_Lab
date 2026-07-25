# Vulnerability Scan Report — `ibtana-visual-editor` v1.2.6.3

- Generated: 2026-07-25 05:15:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af0593ecc6d43f06cfe0c875cdfbe04a8bbfb421ee93ea8827c0bbf7e8598dd9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `whizzie/whizzie.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:setup_widgets_freeSW`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax setup_widgets_freeSW() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/blocks/form/block.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/blocks/form/block.php
+++ b/src/blocks/form/block.php
@@ -69 +69 @@
+          // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
           wp_redirect( $_SERVER['REQUEST_URI'] );
```

### ⚫ SSRF — `admin-menu.php:862` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-menu.php
+++ b/admin-menu.php
@@ -862 +862 @@
+// FIX: wp_http_validate_url( $request_data ) + host allowlist before the request
 $request_data		= wp_remote_post(IBTANA_LICENSE_API_ENDPOINT . 'get_template', $json_args);
```

### ⚫ SSRF — `admin-menu.php:1034` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-menu.php
+++ b/admin-menu.php
@@ -1034 +1034 @@
+// FIX: wp_http_validate_url( $request_data ) + host allowlist before the request
 $request_data		= wp_remote_post(IBTANA_LICENSE_API_ENDPOINT . 'get_template', $json_args);
```

### ⚫ SSRF — `admin-menu.php:1127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-menu.php
+++ b/admin-menu.php
@@ -1127 +1127 @@
+// FIX: wp_http_validate_url( $request_data ) + host allowlist before the request
 $request_data		= wp_remote_post(IBTANA_LICENSE_API_ENDPOINT . 'ibtana_client_get_component', $json_args);
```

### ⚫ SSRF — `classes/ive-notice.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/ive-notice.php
+++ b/classes/ive-notice.php
@@ -89 +89 @@
+// FIX: wp_http_validate_url( $request_data ) + host allowlist before the request
 $request_data			= wp_remote_post( $endpoint, $options );
```

---

```
======================================
Round Summary

Target:          ibtana-visual-editor
Version:         1.2.6.3
Finding:         broken_access_control via authed-ajax:setup_widgets_freeSW
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 5
Root Cause:      wp_ajax_setup_widgets_freeSW -> setup_widgets_freeSW()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
