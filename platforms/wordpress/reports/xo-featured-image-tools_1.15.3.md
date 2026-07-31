# Vulnerability Scan Report — `xo-featured-image-tools` v1.15.3

- Generated: 2026-07-31 15:54:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `52bba7ea5c55cdb19f1897d3fcc6946c73635e2b8c6beab37af0729e37420e70`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin.php:545` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -545 +545 @@
+// FIX: esc_html( $xo_featured_image_tools_values )   /* or esc_attr / wp_kses_post depending on context */
 echo 'new XOFieaturedImageTool(' . wp_json_encode( $xo_featured_image_tools_values, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT ) . ');';
```

### 🟡 XSS — `admin.php:558` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -558 +558 @@
+// FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="' . esc_attr( $post_type->name ) . '" '
```

## Cross-verified false positives

### ⚫ XSS — `admin.php:768` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -768 +768 @@
+			// FIX: esc_html( $filter )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="all" ' . selected( 'all', $filter ) . '>' . esc_html__( 'Featured Image', 'xo-featured-image-tools' ) . '</option>';
```

### ⚫ XSS — `admin.php:769` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -769 +769 @@
+			// FIX: esc_html( $filter )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="notset" ' . selected( 'notset', $filter ) . '>' . esc_html__( 'Not set', 'xo-featured-image-tools' ) . '</option>';
```

---

```
======================================
Round Summary

Target:          xo-featured-image-tools
Version:         1.15.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo 'new XOFieaturedImageTool(' . wp_json_encode( $xo_featured_image_tools_valu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
