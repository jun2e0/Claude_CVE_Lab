# Vulnerability Scan Report — `pochipp` v1.19.0

- Generated: 2026-07-28 04:18:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1752b7d8b7437acdc8c3bd101426de30eaeaf19512c45b22106ccbb49d5f04ae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `inc/thickbox/serach_items.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/thickbox/serach_items.php
+++ b/inc/thickbox/serach_items.php
@@ -30 +30 @@
+		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		tabKey: "<?php echo esc_js( $tab ); ?>", // 現在のタブ種別
```

### ⚫ XSS — `inc/thickbox/serach_items.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/thickbox/serach_items.php
+++ b/inc/thickbox/serach_items.php
@@ -31 +31 @@
+		// FIX: esc_html( $cid )   /* or esc_attr / wp_kses_post depending on context */
 		blockId: "<?php echo esc_js( $cid ); ?>", // ブロックID
```

### ⚫ XSS — `inc/thickbox/serach_items.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/thickbox/serach_items.php
+++ b/inc/thickbox/serach_items.php
@@ -32 +32 @@
+		// FIX: esc_html( $at )   /* or esc_attr / wp_kses_post depending on context */
 		calledAt: "<?php echo esc_js( $at ); ?>", // どこから呼び出されたか
```

### ⚫ XSS — `inc/thickbox/serach_items.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/thickbox/serach_items.php
+++ b/inc/thickbox/serach_items.php
@@ -33 +33 @@
+		// FIX: esc_html( $only )   /* or esc_attr / wp_kses_post depending on context */
 		only: "<?php echo esc_js( $only ); ?>", // 限定検索かどうか
```

### ⚫ XSS — `inc/thickbox/serach_items.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/thickbox/serach_items.php
+++ b/inc/thickbox/serach_items.php
@@ -36 +36 @@
+// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 <div id="pochipp_tb_content" class="pchpp-tb -<?php echo esc_attr( $tab ); ?> wp-core-ui">
```

---

```
======================================
Round Summary

Target:          pochipp
Version:         1.19.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
