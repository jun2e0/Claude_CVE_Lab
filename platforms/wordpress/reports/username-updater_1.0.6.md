# Vulnerability Scan Report — `username-updater` v1.0.6

- Generated: 2026-07-27 07:15:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1842e67bd18c0351ea652af00a602ace8f8e347f6a9b4912eb9edfeb6a78822a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `includes/eup-user-update.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eup-user-update.php
+++ b/includes/eup-user-update.php
@@ -66 +66 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form method="post" id="user_udate" action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `includes/eup-user-update.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eup-user-update.php
+++ b/includes/eup-user-update.php
@@ -74 +74 @@
+                        // FIX: esc_html( $_POST["user_login"] )   /* or esc_attr / wp_kses_post depending on context */
                         <td><input type="text" name="user_login" class="regular-text" id="user_login" value="<?php if (!empty($_POST["user_login"])) echo esc_html($name); ?>"/></td>
```

### ⚫ XSS — `includes/eup-user-update.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eup-user-update.php
+++ b/includes/eup-user-update.php
@@ -78 +78 @@
+                        // FIX: esc_html( $_POST['user_notification'] )   /* or esc_attr / wp_kses_post depending on context */
                         <td><label for="user_notification"><input type="checkbox" name="user_notification" id="user_notification" value="yes" <?php if (isset($_POST['user_notification'])) echo "checked='checked'"; ?>> <?php echo esc_html( __('Send the user an email about their updated username.')) ?></label></td>
```

---

```
======================================
Round Summary

Target:          username-updater
Version:         1.0.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
