# Vulnerability Scan Report — `import-shopify-to-woocommerce` v1.3.5

- Generated: 2026-07-26 23:57:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b1c17692ee857eaaa64e884abbd3aa5fbcc0d848d5068d46598d8c650073f708`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `import-shopify-to-woocommerce.php:163` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/import-shopify-to-woocommerce.php
+++ b/import-shopify-to-woocommerce.php
@@ -163 +163 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 echo( wp_kses_post( nl2br( file_get_contents( $file ) ) ) );//phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟡 LFI — `import-shopify-to-woocommerce.php:945` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/import-shopify-to-woocommerce.php
+++ b/import-shopify-to-woocommerce.php
@@ -945 +945 @@
+// FIX: use an allowlist; validate_file($products) and restrict to a known base dir
 $products = json_decode( file_get_contents( $file_path ), true );//phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

## Cross-verified false positives

### ⚫ XSS — `import-shopify-to-woocommerce.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/import-shopify-to-woocommerce.php
+++ b/import-shopify-to-woocommerce.php
@@ -256 +256 @@
+                            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                             <li><?php printf( wp_kses_post( '<a class="s2w-cancel-download-images-button" href="%s">Cancel downloading</a></strong>' ), esc_url( add_query_arg( array( 's2w_cancel_download_image' => '1', ), $_SERVER['REQUEST_URI'] ) ) ) ?></li>
```

---

```
======================================
Round Summary

Target:          import-shopify-to-woocommerce
Version:         1.3.5
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo( wp_kses_post( nl2br( file_get_contents( $file ) ) ) );//phpcs:ignore WordP
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
