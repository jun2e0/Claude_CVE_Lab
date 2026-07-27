# Vulnerability Scan Report — `w2s-migrate-woo-to-shopify` v1.4.3

- Generated: 2026-07-27 04:32:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cac8fbede21915773d1be7dfbaf888aa659c56e11a8eda4ab07e0b6cf2c01708`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-viw2s-api-ajax-handler.php:170` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-viw2s-api-ajax-handler.php
+++ b/includes/class-viw2s-api-ajax-handler.php
@@ -170 +170 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		error_log( 'POST data: ' . print_r( $_POST, true ) );
```

### 🔵 LFI — `admin/class-vi-w2s-admin.php:1202` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-vi-w2s-admin.php
+++ b/admin/class-vi-w2s-admin.php
@@ -1202 +1202 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		echo( wp_kses_post( nl2br( file_get_contents( $file ) ) ) );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

## Cross-verified false positives

### ⚫ XSS — `admin/class-vi-w2s-admin.php:1202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-vi-w2s-admin.php
+++ b/admin/class-vi-w2s-admin.php
@@ -1202 +1202 @@
+		// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 		echo( wp_kses_post( nl2br( file_get_contents( $file ) ) ) );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          w2s-migrate-woo-to-shopify
Version:         1.4.3
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      error_log( 'POST data: ' . print_r( $_POST, true ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
