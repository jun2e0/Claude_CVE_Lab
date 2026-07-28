# Vulnerability Scan Report — `onesignal-free-web-push-notifications` v3.9.2

- Generated: 2026-07-28 12:52:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf23e6fb24da69d1b135e10eca272779fd0c87e49ef23f8a089cd27b094231c6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 8 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `v3/onesignal-admin/onesignal-admin.php:188` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-admin/onesignal-admin.php
+++ b/v3/onesignal-admin/onesignal-admin.php
@@ -188 +188 @@
+// FIX: esc_html( $hiddenKey )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Current Key: ' . $hiddenKey;
```

### 🟢 XSS — `v3/onesignal-admin/onesignal-admin.php:252` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-admin/onesignal-admin.php
+++ b/v3/onesignal-admin/onesignal-admin.php
@@ -252 +252 @@
+// FIX: esc_html( $settings['notification_on_post'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo (!empty($settings['notification_on_post'])) ? 'checked' : ''; ?>>
```

### 🟢 XSS — `v3/onesignal-admin/onesignal-admin.php:262` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-admin/onesignal-admin.php
+++ b/v3/onesignal-admin/onesignal-admin.php
@@ -262 +262 @@
+// FIX: esc_html( $settings['notification_on_post_update'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo (!empty($settings['notification_on_post_update'])) ? 'checked' : ''; ?>>
```

### 🟢 XSS — `v3/onesignal-admin/onesignal-admin.php:272` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-admin/onesignal-admin.php
+++ b/v3/onesignal-admin/onesignal-admin.php
@@ -272 +272 @@
+// FIX: esc_html( $settings['notification_on_page'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo (!empty($settings['notification_on_page'])) ? 'checked' : ''; ?>>
```

### 🟢 XSS — `v3/onesignal-admin/onesignal-admin.php:282` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-admin/onesignal-admin.php
+++ b/v3/onesignal-admin/onesignal-admin.php
@@ -282 +282 @@
+// FIX: esc_html( $settings['notification_on_page_update'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo (!empty($settings['notification_on_page_update'])) ? 'checked' : ''; ?>>
```

### 🟢 XSS — `v3/onesignal-admin/onesignal-admin.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-admin/onesignal-admin.php
+++ b/v3/onesignal-admin/onesignal-admin.php
@@ -292 +292 @@
+// FIX: esc_html( $settings['notification_on_post_from_plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo (!empty($settings['notification_on_post_from_plugin'])) ? 'checked' : ''; ?>
```

### 🟢 XSS — `v3/onesignal-admin/onesignal-admin.php:313` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-admin/onesignal-admin.php
+++ b/v3/onesignal-admin/onesignal-admin.php
@@ -313 +313 @@
+// FIX: esc_html( $settings['send_to_mobile_platforms'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo (!empty($settings['send_to_mobile_platforms'])) ? 'checked' : ''; ?>>
```

### 🟢 XSS — `v3/onesignal-metabox/onesignal-metabox.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-metabox/onesignal-metabox.php
+++ b/v3/onesignal-metabox/onesignal-metabox.php
@@ -80 +80 @@
+// FIX: esc_html( $os_update_checked )   /* or esc_attr / wp_kses_post depending on context */
 echo $os_update_checked ? 'checked' : '';
```

## Cross-verified false positives

### ⚫ SSRF — `v3/onesignal-helpers.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-helpers.php
+++ b/v3/onesignal-helpers.php
@@ -117 +117 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request("https://onesignal.com/api/v1/notifications/{$notification_id}?app_id=" . get_option('OneSignalWPSetting')['app_id'], $args);
```

### ⚫ SSRF — `v3/onesignal-metabox/onesignal-metabox.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/v3/onesignal-metabox/onesignal-metabox.php
+++ b/v3/onesignal-metabox/onesignal-metabox.php
@@ -40 +40 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://onesignal.com/api/v1/apps/' . get_option('OneSignalWPSetting')['app_id'] . '/segments', $args);
```

---

```
======================================
Round Summary

Target:          onesignal-free-web-push-notifications
Version:         3.9.2
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      echo 'Current Key: ' . $hiddenKey;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
