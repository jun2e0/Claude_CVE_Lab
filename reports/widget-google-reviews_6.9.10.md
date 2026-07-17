# Vulnerability Scan Report — `widget-google-reviews` v6.9.10

- Generated: 2026-07-17 08:44:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `739ebe9328442aef24bbe9ae4dc27084c04fe39aff69da37f1abd1d19ee8adb4`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/admin/class-admin-rateus-ajax.php:30` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rateus-ajax.php
+++ b/includes/admin/class-admin-rateus-ajax.php
@@ -30 +30 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post('https://admin.richplugins.com/plugins/feedback', array(
```

### 🟡 XSS — `includes/class-feed-ajax.php:35` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-feed-ajax.php
+++ b/includes/class-feed-ajax.php
@@ -35 +35 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->view->render($feed->ID, $businesses, $reviews, $options, true);
```

### 🟡 SSRF — `includes/class-settings-save.php:70` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-settings-save.php
+++ b/includes/class-settings-save.php
@@ -70 +70 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_get(GRW_GOOGLE_PLACE_API . 'details/json?placeid=ChIJ3TH9CwFZwokRIvNO1SP0WLg&key=' . $value);
```

### 🟡 SSRF — `includes/class-settings-save.php:72` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-settings-save.php
+++ b/includes/class-settings-save.php
@@ -72 +72 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_get(GRW_GOOGLE_PLACE_API_NEW . 'ChIJ3TH9CwFZwokRIvNO1SP0WLg?fields=rating&key=' . $value);
```

### 🟡 SSRF — `includes/core/class-google-connect.php:152` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/core/class-google-connect.php
+++ b/includes/core/class-google-connect.php
@@ -152 +152 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_get($url);
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-builder-page.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-builder-page.php
+++ b/includes/class-builder-page.php
@@ -85 +85 @@
+                // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" id="grw_current_url" name="<?php echo Post_Types::FEED_POST_TYPE; ?>[current_url]" value="<?php echo home_url(esc_url_raw(wp_unslash($_SERVER['REQUEST_URI']))); ?>">
```

### ⚫ XSS — `includes/class-plugin-overview-ajax.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-plugin-overview-ajax.php
+++ b/includes/class-plugin-overview-ajax.php
@@ -25 +25 @@
+        // FIX: esc_html( $overview )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($overview);
```

---

```
======================================
Round Summary

Target:          widget-google-reviews
Version:         6.9.10
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      $request = wp_remote_post('https://admin.richplugins.com/plugins/feedback', arra
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
