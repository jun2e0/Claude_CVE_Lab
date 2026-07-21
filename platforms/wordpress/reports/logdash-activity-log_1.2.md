# Vulnerability Scan Report — `logdash-activity-log` v1.2

- Generated: 2026-07-17 17:19:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `51ddb6c88eba80f709c2cea36811d7f819ecb2041b6f7faf29cc04bab1e2c1b8`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `src/API/RestEndpoints.php:38` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/API/RestEndpoints.php
+++ b/src/API/RestEndpoints.php
@@ -38 +38 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( [
```

### 🟡 XSS — `src/API/RestEndpoints.php:48` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/API/RestEndpoints.php
+++ b/src/API/RestEndpoints.php
@@ -48 +48 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode([
```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/EventsAdminPage.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/EventsAdminPage.php
+++ b/src/Admin/EventsAdminPage.php
@@ -68 +68 @@
+						// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="page" value="<?php echo esc_attr( $_GET['page'] ); ?>">
```

---

```
======================================
Round Summary

Target:          logdash-activity-log
Version:         1.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo wp_json_encode( [
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
