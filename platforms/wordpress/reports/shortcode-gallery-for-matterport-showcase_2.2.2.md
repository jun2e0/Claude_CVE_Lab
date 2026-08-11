# Vulnerability Scan Report — `shortcode-gallery-for-matterport-showcase` v2.2.2

- Generated: 2026-08-11 05:36:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `970d41451e47a6dd4f2e93316f3bba100200ebc8449c2aaa8e93ad65d880e01f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 CONTENT_DELETE — `wp-matterport-admin.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wpdb_delete, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-matterport-admin.php
+++ b/wp-matterport-admin.php
@@ -42 +42 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				$wpdb->delete( $wpdb->prefix . "wpms", array( 'name' => $_GET["refresh"])); // Custom Table wp_wpms
```

### 🔵 XSS — `wp-matterport-admin.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-matterport-admin.php
+++ b/wp-matterport-admin.php
@@ -89 +89 @@
+		// FIX: esc_html( $_GET["refresh"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo do_shortcode('[matterport admin="true" cols="1" showdate="true" address="true" src="' . urldecode($_GET["refresh"]) . '" showstats="1"]');
```

## Cross-verified false positives

### ⚫ XSS — `wp-matterport-admin.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-matterport-admin.php
+++ b/wp-matterport-admin.php
@@ -75 +75 @@
+	// FIX: esc_html( $_SERVER["PHP_SELF"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<p><a href="' . esc_url($_SERVER["PHP_SELF"]) . '?page=wpms-options&amp;clear=all&amp;_wpnonce='.esc_html($nonce).'">' . esc_html(__('Clear all Matterport Tours from Cache')) . '</a></p>';
```

### ⚫ XSS — `wp-matterport.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-matterport.php
+++ b/wp-matterport.php
@@ -670 +670 @@
-				<a href="<?php echo esc_url($_SERVER["PHP_SELF"]) ?>?page=wpms-options&amp;refresh=<?php echo urlencode($src) ?>&amp;_wpnonce=<?php echo esc_html($nonce); ?>"><?php esc_html_e('Reload Thumbnail / Information','wp-matterport'); ?></a> | 
+				// FIX: esc_html( $_SERVER["PHP_SELF"] )   /* or esc_attr / wp_kses_post depending on context */
+				<a href="<?php echo esc_url($_SERVER["PHP_SELF"]) ?>?page=wpms-options&amp;refresh=<?php echo urlencode($src) ?>&amp;_wpnonce=<?php echo esc_html($nonce); ?>"><?php esc_html_e('Reload Thumbnail / Information','wp-matterport'); ?></a> |
```

---

```
======================================
Round Summary

Target:          shortcode-gallery-for-matterport-showcase
Version:         2.2.2
Finding:         content_delete via wpdb_delete
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $wpdb->delete( $wpdb->prefix . "wpms", array( 'name' => $_GET["refresh"])); // C
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
