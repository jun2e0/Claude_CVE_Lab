# Vulnerability Scan Report — `loginpress` v6.2.5

- Generated: 2026-07-24 15:57:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1280012a7d154037ed75c782746c4d566adf9dcb3d3c7986c9ba8156a4ac5d88`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `classes/class-loginpress-ajax.php:204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-loginpress-ajax.php
+++ b/classes/class-loginpress-ajax.php
@@ -204 +204 @@
+			// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 			$file_content    = file_get_contents( $import_tmp_name ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file reading is safe here.
```

## Cross-verified false positives

### ⚫ XSS — `include/template-loginpress.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/template-loginpress.php
+++ b/include/template-loginpress.php
@@ -376 +376 @@
+						// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="redirect_to" value="<?php echo esc_url( wp_unslash( $_GET['redirect_to'] ) ); // phpcs:ignore ?>" />
```

### ⚫ XSS — `include/template-loginpress.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/template-loginpress.php
+++ b/include/template-loginpress.php
@@ -382 +382 @@
+						// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="action" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['action'] ) ) ); // phpcs:ignore ?>" />
```

---

```
======================================
Round Summary

Target:          loginpress
Version:         6.2.5
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $file_content    = file_get_contents( $import_tmp_name ); // phpcs:ignore WordPr
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
