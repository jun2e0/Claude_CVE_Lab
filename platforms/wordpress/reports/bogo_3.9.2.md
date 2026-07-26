# Vulnerability Scan Report — `bogo` v3.9.2

- Generated: 2026-07-26 13:37:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aaccf97bf89eed6dda4ceae517a98a4f308088aeec0b64e4ef0d8d59af565e66`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ XSS — `admin/admin.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -353 +353 @@
+	// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

### ⚫ XSS — `admin/admin.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -462 +462 @@
+// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ?? '' ); ?>" />
```

### ⚫ XSS — `admin/admin.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -463 +463 @@
+// FIX: esc_html( $_REQUEST['locale'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="locale" value="<?php echo esc_attr( $_REQUEST['locale'] ?? '' ); ?>" />
```

### ⚫ XSS — `admin/admin.php:473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -473 +473 @@
+// FIX: esc_html( $_GET['paged'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="paged" value="<?php echo absint( $_GET['paged'] ?? '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          bogo
Version:         3.9.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
