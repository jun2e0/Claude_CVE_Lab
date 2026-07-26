# Vulnerability Scan Report — `user-activity-tracking-and-log` v4.3.1

- Generated: 2026-07-26 15:02:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `463a3d70ba5b91d8395724a2db79c031497224d12ba3c0db55f2249c33dcbe84`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ XSS — `controllers/class-moove-activity-controller.php:467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/class-moove-activity-controller.php
+++ b/controllers/class-moove-activity-controller.php
@@ -467 +467 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `controllers/class-moove-activity-controller.php:854` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/class-moove-activity-controller.php
+++ b/controllers/class-moove-activity-controller.php
@@ -854 +854 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `controllers/class-moove-activity-controller.php:692` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/class-moove-activity-controller.php
+++ b/controllers/class-moove-activity-controller.php
@@ -692 +692 @@
+		// FIX: esc_html( $payload )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_json_encode( $payload );
```

### ⚫ XSS — `views/moove/admin/settings/activity-log.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/moove/admin/settings/activity-log.php
+++ b/views/moove/admin/settings/activity-log.php
@@ -103 +103 @@
+// FIX: esc_html( $sub_menu_tab )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wrap moove-activity-plugin-wrap uat-clearfix uat-active-submenu-<?php echo esc_attr( $sub_menu_tab ); ?> <?php echo isset( $_GET['collapsed'] ) ? 'uat-collapsed' : ''; ?>" id="uat-settings-cnt">
```

---

```
======================================
Round Summary

Target:          user-activity-tracking-and-log
Version:         4.3.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
