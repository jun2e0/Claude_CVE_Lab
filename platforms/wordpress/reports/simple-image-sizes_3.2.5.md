# Vulnerability Scan Report — `simple-image-sizes` v3.2.5

- Generated: 2026-07-27 05:20:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `799047d99d101dc290a58aab2053c89cc8e48654924acb2786d9a36917574ca5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `classes/Admin/Media.php:650` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Media.php
+++ b/classes/Admin/Media.php
@@ -650 +650 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $attachments )   /* never interpolate raw */
 $attachments = $wpdb->get_var(
```

## Cross-verified false positives

### ⚫ XSS — `classes/Admin/Media.php:419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Media.php
+++ b/classes/Admin/Media.php
@@ -419 +419 @@
+				   // FIX: esc_html( $args['name'] )   /* or esc_attr / wp_kses_post depending on context */
 				   id="<?php echo esc_attr( 'custom_image_sizes[' . $args['name'] . '][s]' ); ?>" <?php checked( $show, 1 ); ?>
```

### ⚫ XSS — `classes/Admin/Media.php:420` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Media.php
+++ b/classes/Admin/Media.php
@@ -420 +420 @@
+				   // FIX: esc_html( $show )   /* or esc_attr / wp_kses_post depending on context */
 				   class="s show" base_s='<?php echo esc_attr( $show ); ?>'
```

---

```
======================================
Round Summary

Target:          simple-image-sizes
Version:         3.2.5
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $attachments = $wpdb->get_var(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
