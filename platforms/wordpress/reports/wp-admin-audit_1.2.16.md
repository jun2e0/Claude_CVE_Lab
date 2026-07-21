# Vulnerability Scan Report — `wp-admin-audit` v1.2.16

- Generated: 2026-07-17 13:36:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e80d77fe009f1522e02d90ccc6806a071886d726b6a94672601330985b8291d9`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 7 |

## Findings (candidates / confirmed)

### 🟡 LFI — `classes/Sensors/File.php:77` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Sensors/File.php
+++ b/classes/Sensors/File.php
@@ -77 +77 @@
+// FIX: use an allowlist; validate_file($previousContent) and restrict to a known base dir
 $previousContent = file_get_contents($realFile);
```

### 🟡 SQLI — `classes/Views/BaseList.php:978` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Views/BaseList.php
+++ b/classes/Views/BaseList.php
@@ -978 +978 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🔵 XSS — `classes/Sensors/Settings.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/Sensors/Settings.php
+++ b/classes/Sensors/Settings.php
@@ -38 +38 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         WADA_Log::debug('Settings -> onAdminInit POST: '.print_r($_POST, true));
```

### 🔵 XSS — `classes/Views/Info.php:117` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/Views/Info.php
+++ b/classes/Views/Info.php
@@ -117 +117 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             WADA_Log::debug('Infos->submit POST: '.print_r($_POST, true));
```

### 🔵 XSS — `classes/Views/NotificationWizard.php:37` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/Views/NotificationWizard.php
+++ b/classes/Views/NotificationWizard.php
@@ -37 +37 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             WADA_Log::debug('NotificationWizard->submit post: '.print_r($_POST, true));
```

### ⚪ XSS — `classes/Views/BaseList.php:1104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Views/BaseList.php
+++ b/classes/Views/BaseList.php
@@ -1104 +1104 @@
+        // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
         WADA_Log::debug('csvExportAjaxResponse GET: '.print_r($_GET, true));
```

### ⚪ XSS — `classes/Views/Extensions.php:194` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Views/Extensions.php
+++ b/classes/Views/Extensions.php
@@ -194 +194 @@
+        // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
         WADA_Log::debug('getExtensionStatusFilterFromRequest _GET: '.print_r($_GET, true));
```

### ⚪ XSS — `classes/Views/NotificationWizard.php:168` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Views/NotificationWizard.php
+++ b/classes/Views/NotificationWizard.php
@@ -168 +168 @@
+        // FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
         WADA_Log::debug('NotificationWizard request: '.print_r($_REQUEST, true));
```

### ⚪ XSS — `classes/Views/NotificationWizard.php:959` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Views/NotificationWizard.php
+++ b/classes/Views/NotificationWizard.php
@@ -959 +959 @@
+        // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
         WADA_Log::debug('userSearchAjaxResponse GET: '.print_r($_GET, true));
```

### ⚪ XSS — `classes/Views/Sensor.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Views/Sensor.php
+++ b/classes/Views/Sensor.php
@@ -28 +28 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         WADA_Log::debug('saveFormSubmission: '.print_r($_POST, true));
```

### ⚪ XSS — `classes/Views/Settings.php:58` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Views/Settings.php
+++ b/classes/Views/Settings.php
@@ -58 +58 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             WADA_Log::debug('Extensions Form submit! '.print_r($_POST, true));
```

### ⚪ XSS — `wp-admin-audit.php:144` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-admin-audit.php
+++ b/wp-admin-audit.php
@@ -144 +144 @@
+                // FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
                 WADA_Log::debug('WADA Setup REQUEST: ' . print_r($_REQUEST, true));
```

---

```
======================================
Round Summary

Target:          wp-admin-audit
Version:         1.2.16
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      $previousContent = file_get_contents($realFile);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
