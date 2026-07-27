# Vulnerability Scan Report — `transmail` v3.3.3

- Generated: 2026-07-27 06:18:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c8f2014c891e6d1c56b227281b59e26a6065846348b6e8aaaef7d9ac1c77540`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `transMail.php:1423` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:delete_failed_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax delete_failed_email() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `transMail.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/transMail.php
+++ b/transMail.php
@@ -249 +249 @@
+        // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
         <form method="post" enctype="multipart/form-data" action="<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>">
```

### ⚫ XSS — `transMail.php:664` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/transMail.php
+++ b/transMail.php
@@ -664 +664 @@
+        // FIX: esc_html( $temp_data )   /* or esc_attr / wp_kses_post depending on context */
         echo 'var tempData = ' . json_encode($temp_data) . ';';
```

### ⚫ XSS — `transMail.php:668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/transMail.php
+++ b/transMail.php
@@ -668 +668 @@
+        // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
         <form method="post" action="<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>" onsubmit="return validateForm()">
```

### ⚫ XSS — `transMail.php:858` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/transMail.php
+++ b/transMail.php
@@ -858 +858 @@
+        // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
         <form method="post" enctype="multipart/form-data" action="<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>">
```

---

```
======================================
Round Summary

Target:          transmail
Version:         3.3.3
Finding:         broken_access_control via authed-ajax:delete_failed_email
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      wp_ajax_delete_failed_email -> delete_failed_email()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
