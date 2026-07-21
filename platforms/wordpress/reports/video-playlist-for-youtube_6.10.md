# Vulnerability Scan Report — `video-playlist-for-youtube` v6.10

- Generated: 2026-07-18 13:44:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c88b1eeb65733227d787c44ab216465c4e89c0ec8231ed1d7b7155378863ba27`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `video-playlist-ytb-plugin.php:485` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/video-playlist-ytb-plugin.php
+++ b/video-playlist-ytb-plugin.php
@@ -485 +485 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get("https://www.googleapis.com/youtube/v3/videos?id=" . $vid . "&part=contentDetails,statistics&key=" . $get_Gapi_key[0]);
```

## Cross-verified false positives

### ⚫ XSS — `vpfy-settings-pg.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vpfy-settings-pg.php
+++ b/vpfy-settings-pg.php
@@ -34 +34 @@
+            // FIX: esc_html( $dashboard )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_attr($dashboard);  ?>" class="nav-tab <?php echo (!isset($_GET['tab']) || $_GET['tab'] == 'dashboard' ) ? 'nav-tab-active' : ''; ?>"><?php esc_attr_e('Dashboard', 'video-playlist-for-youtube'); ?></a>
```

### ⚫ XSS — `vpfy-settings-pg.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vpfy-settings-pg.php
+++ b/vpfy-settings-pg.php
@@ -35 +35 @@
+            // FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_attr($settings); ?>" class="nav-tab <?php echo (isset($_GET['tab']) && $_GET['tab'] == 'settings' ) ? 'nav-tab-active' : ''; ?>"><?php esc_attr_e('General Settings', 'video-playlist-for-youtube'); ?></a>
```

### ⚫ XSS — `vpfy-settings-pg.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vpfy-settings-pg.php
+++ b/vpfy-settings-pg.php
@@ -36 +36 @@
+            // FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_attr($api); ?>" class="nav-tab <?php echo (isset($_GET['tab']) && $_GET['tab'] == 'api' ) ? 'nav-tab-active' : ''; ?>"><?php esc_attr_e('YouTube API', 'video-playlist-for-youtube'); ?></a>
```

### ⚫ XSS — `vpfy-settings-pg.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vpfy-settings-pg.php
+++ b/vpfy-settings-pg.php
@@ -37 +37 @@
+            // FIX: esc_html( $help )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_attr($help); ?>" class="nav-tab <?php echo (isset($_GET['tab']) && $_GET['tab'] == 'help' ) ? 'nav-tab-active' : ''; ?>"><?php esc_attr_e('Help/Usage', 'video-playlist-for-youtube'); ?></a>
```

---

```
======================================
Round Summary

Target:          video-playlist-for-youtube
Version:         6.10
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      $response = wp_remote_get("https://www.googleapis.com/youtube/v3/videos?id=" . $
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
