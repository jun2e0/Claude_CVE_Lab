# Vulnerability Scan Report — `learnpress-import-export` v4.1.5

- Generated: 2026-07-27 06:14:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f1d4bad588b0e7288e1dbedd852217fa10bff7f6b01a11f2c534f989c7853d60`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/admin/views/learnpress/export/step-1.php:63` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/learnpress/export/step-1.php
+++ b/inc/admin/views/learnpress/export/step-1.php
@@ -63 +63 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="exporter" value="<?php echo LP_Request::get_param('exporter');?>">
```

## Cross-verified false positives

### ⚫ XSS — `inc/admin/views/learnpress/import-user/step-1.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/learnpress/import-user/step-1.php
+++ b/inc/admin/views/learnpress/import-user/step-1.php
@@ -29 +29 @@
+// FIX: esc_html( $_REQUEST['file'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="import-user-file" value="tmp/<?php echo esc_attr( basename( $_REQUEST['file'] ?? '' ) ); ?>"/>
```

### ⚫ XSS — `inc/admin/views/learnpress/import/step-1.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/learnpress/import/step-1.php
+++ b/inc/admin/views/learnpress/import/step-1.php
@@ -29 +29 @@
+// FIX: esc_html( $_REQUEST['file'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="import-file" value="tmp/<?php echo esc_attr( basename( $_REQUEST['file'] ?? '' ) ); ?>"/>
```

---

```
======================================
Round Summary

Target:          learnpress-import-export
Version:         4.1.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      <input type="hidden" name="exporter" value="<?php echo LP_Request::get_param('ex
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
