# Vulnerability Scan Report — `sirv` v8.2.4

- Generated: 2026-07-17 13:45:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b01262b863b275c5a62347c8f0b0a22d7f448415f9f71c6bb09fb96b2ec27d94`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 11 |

## Findings (candidates / confirmed)

### 🟠 XSS — `sirv.php:5787` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5787 +5787 @@
+  // FIX: esc_html( $notice_id )   /* or esc_attr / wp_kses_post depending on context */
   echo 'Notice ' . $notice_id . ' set status to ' . $dismiss_type;
```

### 🟡 DESERIALIZE — `sirv.php:5502` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5502 +5502 @@
+// FIX: json_decode($row['images']) OR unserialize($row['images'], ['allowed_classes' => false])
 $row['images'] = unserialize($row['images']);
```

### 🟡 DESERIALIZE — `sirv.php:5503` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5503 +5503 @@
+// FIX: json_decode($row['shortcode_options']) OR unserialize($row['shortcode_options'], ['allowed_classes' => false])
 $row['shortcode_options'] = unserialize($row['shortcode_options']);
```

### 🟡 DESERIALIZE — `sirv.php:5555` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5555 +5555 @@
+// FIX: json_decode($shortcodes[$index]) OR unserialize($shortcodes[$index], ['allowed_classes' => false])
 $shortcodes[$index]['images'] = unserialize($shortcode['images']);
```

### 🟡 DESERIALIZE — `sirv.php:5556` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5556 +5556 @@
+// FIX: json_decode($shortcodes[$index]) OR unserialize($shortcodes[$index], ['allowed_classes' => false])
 $shortcodes[$index]['shortcode_options'] = unserialize($shortcode['shortcode_options']);
```

### 🟡 SQLI — `sirv.php:5636` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5636 +5636 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->query("DELETE FROM $sh_table WHERE ID IN($ids)");
```

### ⚪ XSS — `plugdata/options.php:105` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugdata/options.php
+++ b/plugdata/options.php
@@ -105 +105 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a class="nav-tab nav-tab-sirv-settings <?php echo ($active_tab == '#sirv-settings') ? 'nav-tab-active' : '' ?>" href="#sirv-settings" data-link="settings"><span class="dashicons dashicons-admin-generic"></span><span class="sirv-tab-txt">Settings</span></a>
```

### ⚪ XSS — `plugdata/options.php:107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugdata/options.php
+++ b/plugdata/options.php
@@ -107 +107 @@
+          // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
           <a class="nav-tab nav-tab-sirv-woo <?php echo ($active_tab == '#sirv-woo') ? 'nav-tab-active' : '' ?>" href="#sirv-woo" data-link="woo"><span class="dashicons dashicons-cart"></span><span class="sirv-tab-txt">WooCommerce</span></a>
```

### ⚪ XSS — `plugdata/options.php:109` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugdata/options.php
+++ b/plugdata/options.php
@@ -109 +109 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a class="nav-tab nav-tab-sirv-cache <?php echo ($active_tab == '#sirv-cache') ? 'nav-tab-active' : '' ?>" href="#sirv-cache" data-link="cache"><span class="dashicons dashicons-update"></span><span class="sirv-tab-txt">Synchronization</span></a>
```

### ⚪ XSS — `sirv.php:1273` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -1273 +1273 @@
+  // FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
   echo sirv_get_wp_notice($notice, $notice_id, $notice_type, true, $dismiss_type, $is_renew_status);
```

### ⚪ XSS — `sirv.php:1296` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -1296 +1296 @@
+    // FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
     echo sirv_get_wp_notice($notice, $notice_id, 'warning', false);
```

### ⚪ XSS — `sirv.php:1411` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -1411 +1411 @@
+      // FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
       echo sirv_get_wp_notice($notice, $notice_id, 'info', true, 'noticed');
```

### ⚪ XSS — `sirv.php:2435` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -2435 +2435 @@
+    // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
     echo $data;
```

### ⚪ PATH_TRAVERSAL — `sirv.php:5249` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5249 +5249 @@
+  // FIX: sanitize_file_name( basename( $tmp_filepath ) ) + base-dir containment check
   file_put_contents($tmp_filepath, $binPart, FILE_APPEND);
```

### ⚪ SQLI — `sirv.php:5587` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5587 +5587 @@
+  // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
   $data = $wpdb->get_row("
```

### ⚪ XSS — `sirv.php:6207` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -6207 +6207 @@
+      // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
       echo Report::generateFailedImagesHTMLReport($data, $error_id);
```

### ⚪ SSRF — `sirv.php:7297` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -7297 +7297 @@
+    // FIX: wp_http_validate_url( $data ) + host allowlist before the request
     $data = curl_exec($curl);
```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:5746` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_dismiss_notice() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6083` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_setup_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_setup_credentials() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_disconnect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_disconnect() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6449` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_wp_media_library_size`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_wp_media_library_size() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6700` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_css_images_proccess`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_css_images_proccess() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:7368` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_save_troubleshooting_issues_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_save_troubleshooting_issues_status() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sirv
Version:         8.2.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      23  FalsePositives(x-verified): 0
Root Cause:      echo 'Notice ' . $notice_id . ' set status to ' . $dismiss_type;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
