# Vulnerability Scan Report — `the-post-grid` v7.9.3

- Generated: 2026-07-28 14:34:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d0fd94d903910a194fd8a4cda62ca3bcbadb80b04f05560934bbd542557417c2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `app/Helpers/Fns.php:145` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/app/Helpers/Fns.php
+++ b/app/Helpers/Fns.php
@@ -145 +145 @@
+		// FIX: strip CR/LF and sanitize before header( $cookie_name )
 		setcookie( $cookie_name, wp_json_encode( $viewed_posts ), time() + $cookie_exprie_after, COOKIEPATH, COOKIE_DOMAIN, is_ssl() );
```

## Cross-verified false positives

### ⚫ SSRF — `app/Controllers/BlocksController.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Controllers/BlocksController.php
+++ b/app/Controllers/BlocksController.php
@@ -117 +117 @@
+// FIX: wp_http_validate_url( $layoutRequest ) + host allowlist before the request
 $layoutRequest     = wp_remote_get( $BASE_URL, $post_args );
```

### ⚫ SSRF — `app/Controllers/ElementorController.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ElementorController.php
+++ b/app/Controllers/ElementorController.php
@@ -167 +167 @@
+// FIX: wp_http_validate_url( $layoutRequest ) + host allowlist before the request
 $layoutRequest     = wp_remote_get( $BASE_URL, $post_args );
```

### ⚫ SSRF — `app/Controllers/BlocksController.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/BlocksController.php
+++ b/app/Controllers/BlocksController.php
@@ -83 +83 @@
+// FIX: wp_http_validate_url( $layoutRequest ) + host allowlist before the request
 $layoutRequest     = wp_remote_get( $BASE_URL, $post_args );
```

### ⚫ SSRF — `app/Controllers/ElementorController.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ElementorController.php
+++ b/app/Controllers/ElementorController.php
@@ -131 +131 @@
+// FIX: wp_http_validate_url( $layoutRequest ) + host allowlist before the request
 $layoutRequest     = wp_remote_get( $BASE_URL, $post_args );
```

### ⚫ LFI — `app/Controllers/AjaxController.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/AjaxController.php
+++ b/app/Controllers/AjaxController.php
@@ -101 +101 @@
+			// FIX: use an allowlist; validate_file($term) and restrict to a known base dir
 			$term   = isset( $_REQUEST['include'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['include'] ) ) : null;
```

---

```
======================================
Round Summary

Target:          the-post-grid
Version:         7.9.3
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 5
Root Cause:      setcookie( $cookie_name, wp_json_encode( $viewed_posts ), time() + $cookie_expri
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
