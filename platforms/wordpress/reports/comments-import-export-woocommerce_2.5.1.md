# Vulnerability Scan Report — `comments-import-export-woocommerce` v2.5.1

- Generated: 2026-07-18 13:58:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `65a405a5d77af06b0c6c64f4bd13f9762b2db5817e3e4848acba020b65b4e794`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/importer/class-hf_cmt_impexpcsv-import.php:232` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/importer/class-hf_cmt_impexpcsv-import.php
+++ b/includes/importer/class-hf_cmt_impexpcsv-import.php
@@ -232 +232 @@
+                                    // FIX: esc_html( $_POST['map_from'] )   /* or esc_attr / wp_kses_post depending on context */
                                     mapping: '<?php echo wp_json_encode( ( ! empty($_POST['map_from']) ? array_map( 'sanitize_text_field', wp_unslash( (array) $_POST['map_from'] ) ) : array() ) ); ?>',
```

### 🟠 XSS — `includes/importer/class-hf_cmt_impexpcsv-import.php:234` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/importer/class-hf_cmt_impexpcsv-import.php
+++ b/includes/importer/class-hf_cmt_impexpcsv-import.php
@@ -234 +234 @@
+                                    // FIX: esc_html( $_POST['eval_field'] )   /* or esc_attr / wp_kses_post depending on context */
                                     eval_field: '<?php echo wp_json_encode( ( ! empty($_POST['eval_field']) ? array_map( 'sanitize_text_field', wp_unslash( (array) $_POST['eval_field'] ) ) : array() ), JSON_HEX_APOS); ?>',
```

### 🟡 SSRF — `includes/class-wf-cmt_impexp-plugin-uninstall-feedback.php:249` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wf-cmt_impexp-plugin-uninstall-feedback.php
+++ b/includes/class-wf-cmt_impexp-plugin-uninstall-feedback.php
@@ -249 +249 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post('https://feedback.webtoffee.com/wp-json/wtcmtie/v1/uninstall', array(
```

### 🟡 DESERIALIZE — `includes/exporter/class-hf_cmt_impexpcsv-exporter.php:247` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/exporter/class-hf_cmt_impexpcsv-exporter.php
+++ b/includes/exporter/class-hf_cmt_impexpcsv-exporter.php
@@ -247 +247 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = maybe_unserialize(maybe_unserialize($value));
```

### 🟡 LFI — `includes/importer/class-hf_cmt_impexpcsv-import.php:340` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/importer/class-hf_cmt_impexpcsv-import.php
+++ b/includes/importer/class-hf_cmt_impexpcsv-import.php
@@ -340 +340 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = @fopen( $file, 'r' );  // @codingStandardsIgnoreLine.
```

### 🟣 BROKEN_ACCESS_CONTROL — `hf-comments-import-export.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcie_wt_review_plugin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review_plugin() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/importer/class-hf_cmt_impexpcsv-import.php:1377` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/importer/class-hf_cmt_impexpcsv-import.php
+++ b/includes/importer/class-hf_cmt_impexpcsv-import.php
@@ -1377 +1377 @@
+        // FIX: esc_html( $_GET['merge'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<h2>' . (empty($_GET['merge']) ? esc_html__('Import', 'comments-import-export-woocommerce') : esc_html__('Merge WordPress Comments', 'comments-import-export-woocommerce')) . '</h2>'; // @codingStandardsIgnoreLine.
```

---

```
======================================
Round Summary

Target:          comments-import-export-woocommerce
Version:         2.5.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      mapping: '<?php echo wp_json_encode( ( ! empty($_POST['map_from']) ? array_map( 
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
