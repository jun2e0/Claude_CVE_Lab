# Vulnerability Scan Report — `secure-custom-fields` v6.9.5

- Generated: 2026-10-06 22:39:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2f3c6be871e23192bbcaf0f0870a8103678b078d168983cb39d95e0b0d25dbf3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 5 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/admin/post-types/admin-field-group.php:539` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/admin-field-group.php
+++ b/includes/admin/post-types/admin-field-group.php
@@ -539 +539 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '' .
```

### 🟡 XSS — `includes/fields/class-acf-field-flexible-content.php:1394` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/fields/class-acf-field-flexible-content.php
+++ b/includes/fields/class-acf-field-flexible-content.php
@@ -1394 +1394 @@
+// FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
 echo acf_esc_html( $title );
```

### 🟢 RCE — `includes/blocks-auto-inline-editing.php:156` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $block/$render_callback)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/blocks-auto-inline-editing.php
+++ b/includes/blocks-auto-inline-editing.php
@@ -156 +156 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $render_callback ) + allowlist
 call_user_func( $render_callback, $block, $content, $is_preview, $post_id, $wp_block, $context );
```

### 🟢 XSS — `includes/blocks.php:800` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attributes)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/blocks.php
+++ b/includes/blocks.php
@@ -800 +800 @@
+// FIX: esc_html( $attributes['name'] )   /* or esc_attr / wp_kses_post depending on context */
 echo acf_get_empty_block_form_html( $attributes['name'] ); //phpcs:ignore -- escaped in function.
```

### 🟢 XSS — `includes/blocks.php:1077` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attributes)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/blocks.php
+++ b/includes/blocks.php
@@ -1077 +1077 @@
+// FIX: esc_html( $block['render_callback'] )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_inline_editing_attributes_to_render_callback( $block['render_callback'], $block, $content, $is_preview, $post_id, $wp_block, $context );
```

### 🟢 RCE — `includes/blocks.php:1079` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $attributes)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/blocks.php
+++ b/includes/blocks.php
@@ -1079 +1079 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $block['render_callback'] ) + allowlist
 call_user_func( $block['render_callback'], $block, $content, $is_preview, $post_id, $wp_block, $context );
```

### 🟢 RCE — `includes/blocks.php:1337` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $block_type)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/blocks.php
+++ b/includes/blocks.php
@@ -1337 +1337 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $block_type['enqueue_assets'] ) + allowlist
 call_user_func( $block_type['enqueue_assets'], $block_type );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/acf-meta-functions.php:174` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Meta/Option.php:88` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          secure-custom-fields
Version:         6.9.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      echo '' .
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
