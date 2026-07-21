# Vulnerability Scan Report — `embed-peertube-playlist` v1.22

- Generated: 2026-07-18 01:58:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b947d1eaac6d42efb20cd46c2bc95105d3d3f6a3f08e10c8e998d0c42c6f6ce`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ SQLI — `peertube-playlist.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/peertube-playlist.php
+++ b/peertube-playlist.php
@@ -179 +179 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare( "INSERT INTO ".$wpdb->prefix . "playlists_peertube (`name`, `peertube_url`, `playlist_id`, `template`, `text_size`, `text_color`, `desc_text_color`, `bg_color`, `show_title`, `show_description`) VALUES (%s, %s, %s, %d, %d, %s, %s, %s, %d, %d)", sanitize_text_field($_POST['name']), sanitize_url(rtrim($_POST['peertube_url'], '/')), $playlist_id, 'grid', (int)$_POST['text_size'], sanitize_hex_color($_POST['text_color']), $desc_text_color, $bg_color, $show_title, $show_description));
```

### ⚫ SQLI — `peertube-playlist.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/peertube-playlist.php
+++ b/peertube-playlist.php
@@ -190 +190 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare( "UPDATE ".$wpdb->prefix . "playlists_peertube SET `name` = %s, `peertube_url` = %s, `playlist_id` = %s, `template` = %d, `text_size` = %d, `text_color` = %s, `show_description` = %d WHERE id = %d",	sanitize_text_field($_POST['name']), sanitize_url(rtrim($_POST['peertube_url'], '/')), $playlist_id, 'grid', (int)$_POST['text_size'], sanitize_hex_color($_POST['text_color']), $show_description, (int)$_POST['id']));
```

### ⚫ SQLI — `peertube-playlist.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/peertube-playlist.php
+++ b/peertube-playlist.php
@@ -219 +219 @@
-			$res = $wpdb->query($wpdb->prepare( "DELETE FROM ".$wpdb->prefix . "playlists_peertube WHERE id=%d", $_POST['id']));	
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
+			$res = $wpdb->query($wpdb->prepare( "DELETE FROM ".$wpdb->prefix . "playlists_peertube WHERE id=%d", $_POST['id']));
```

---

```
======================================
Round Summary

Target:          embed-peertube-playlist
Version:         1.22
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
