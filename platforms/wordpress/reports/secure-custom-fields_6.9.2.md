# Vulnerability Scan Report — `secure-custom-fields` v6.9.2

- Generated: 2026-07-24 12:30:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40f72fa0d1829c8be89e5f8902b4d5625a40ede91884e55c4e8c5b72fd1ed799`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/blocks-auto-inline-editing.php:156` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $block/$context/$render_callback)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/blocks-auto-inline-editing.php
+++ b/includes/blocks-auto-inline-editing.php
@@ -156 +156 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $render_callback ) + allowlist
 call_user_func( $render_callback, $block, $content, $is_preview, $post_id, $wp_block, $context );
```

### 🟢 XSS — `includes/blocks.php:799` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attributes/$context)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/blocks.php
+++ b/includes/blocks.php
@@ -799 +799 @@
+// FIX: esc_html( $attributes['name'] )   /* or esc_attr / wp_kses_post depending on context */
 echo acf_get_empty_block_form_html( $attributes['name'] ); //phpcs:ignore -- escaped in function.
```

### 🟢 XSS — `includes/blocks.php:1076` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attributes/$context)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/blocks.php
+++ b/includes/blocks.php
@@ -1076 +1076 @@
+// FIX: esc_html( $block['render_callback'] )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_inline_editing_attributes_to_render_callback( $block['render_callback'], $block, $content, $is_preview, $post_id, $wp_block, $context );
```

### 🟢 RCE — `includes/blocks.php:1078` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $attributes/$context)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/blocks.php
+++ b/includes/blocks.php
@@ -1078 +1078 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $block['render_callback'] ) + allowlist
 call_user_func( $block['render_callback'], $block, $content, $is_preview, $post_id, $wp_block, $context );
```

### 🟢 RCE — `includes/blocks.php:1315` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $block_type)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/blocks.php
+++ b/includes/blocks.php
@@ -1315 +1315 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $block_type['enqueue_assets'] ) + allowlist
 call_user_func( $block_type['enqueue_assets'], $block_type );
```

---

```
======================================
Round Summary

Target:          secure-custom-fields
Version:         6.9.2
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      call_user_func( $render_callback, $block, $content, $is_preview, $post_id, $wp_b
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
