# Vulnerability Scan Report — `wp-qrcode-me-v-card` v1.8.0

- Generated: 2026-07-20 14:49:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d02506e0d1003f04a3ee1805c5725a5d662512dcf0210f1a689e23bd911f8443`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `controller/class-wqm-qr-code-type.php:169` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controller/class-wqm-qr-code-type.php
+++ b/controller/class-wqm-qr-code-type.php
@@ -169 +169 @@
+// FIX: esc_html( $is_static_vcfqrcode )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li>- ' . __( 'vcf qrcode', 'wp-qrcode-me-v-card' ) . ': ' . ( $is_static_vcfqrcode
```

### ⚪ XSS — `controller/class-wqm-qr-code-type.php:140` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controller/class-wqm-qr-code-type.php
+++ b/controller/class-wqm-qr-code-type.php
@@ -140 +140 @@
+							// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<strong>[' . WQM_Shortcode::SHORTCODE_NAME . ' card_id="' . $post_id . '"]</strong><br/>';
```

### ⚪ XSS — `controller/class-wqm-qr-code-type.php:141` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controller/class-wqm-qr-code-type.php
+++ b/controller/class-wqm-qr-code-type.php
@@ -141 +141 @@
+							// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 							echo get_the_post_thumbnail( $post_id, array( 80, 80 ) );
```

### ⚪ XSS — `controller/class-wqm-qr-code-type.php:144` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controller/class-wqm-qr-code-type.php
+++ b/controller/class-wqm-qr-code-type.php
@@ -144 +144 @@
+							// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<strong>[' . WQM_Shortcode::SHORTCODE_NAME . ' card_id="' . $post_id . '" vcfcode]</strong><br/>';
```

### ⚪ XSS — `controller/class-wqm-qr-code-type.php:184` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controller/class-wqm-qr-code-type.php
+++ b/controller/class-wqm-qr-code-type.php
@@ -184 +184 @@
+							// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<li>- <a target="_blank" href="/?qr-code=' . $post_id . '">' . __( '.vcf file', 'wp-qrcode-me-v-card' ) . '</a>';
```

---

```
======================================
Round Summary

Target:          wp-qrcode-me-v-card
Version:         1.8.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo '<li>- ' . __( 'vcf qrcode', 'wp-qrcode-me-v-card' ) . ': ' . ( $is_static_
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
