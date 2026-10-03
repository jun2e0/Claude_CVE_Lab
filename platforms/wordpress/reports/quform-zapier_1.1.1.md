# Vulnerability Scan Report — `quform-zapier` v1.1.1

- Generated: 2026-10-03 02:33:30Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f17a6ab16df16e919d639278e92dc7596f0c168b953ceae2d0d387229b673c44`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ XSS — `library/Quform/Zapier/Integration/List/Table.php:443` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/Quform/Zapier/Integration/List/Table.php
+++ b/library/Quform/Zapier/Integration/List/Table.php
@@ -443 +443 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `library/Quform/Zapier/Integration/List/Table.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/Quform/Zapier/Integration/List/Table.php
+++ b/library/Quform/Zapier/Integration/List/Table.php
@@ -445 +445 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `library/Quform/Zapier/Integration/List/Table.php:447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/Quform/Zapier/Integration/List/Table.php
+++ b/library/Quform/Zapier/Integration/List/Table.php
@@ -447 +447 @@
+            // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `library/Quform/Zapier/Integration/List/Table.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/Quform/Zapier/Integration/List/Table.php
+++ b/library/Quform/Zapier/Integration/List/Table.php
@@ -449 +449 @@
+            // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          quform-zapier
Version:         1.1.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
