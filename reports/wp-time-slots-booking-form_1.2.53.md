# Vulnerability Scan Report — `wp-time-slots-booking-form` v1.2.53

- Generated: 2026-07-17 05:15:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2f52d84dc8c6d1526ca79287a926f83dd02d069fa9247cf24eabf1cbb3f00b4c`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 8 |
| ⚫ likely_false_positive | 29 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `cp-admin-int-message-list.inc.php:69` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -69 +69 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($myrows[0]->posted_data);
```

### 🟡 DESERIALIZE — `cp-admin-int-message-list.inc.php:374` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -374 +374 @@
+// FIX: json_decode($posted_data) OR unserialize($posted_data, ['allowed_classes' => false])
 $posted_data = unserialize($events[$i]->posted_data);
```

### 🟡 DESERIALIZE — `cp-admin-int-report.inc.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -86 +86 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($item->posted_data);
```

### 🟡 SSRF — `cp-feedback.php:60` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-feedback.php
+++ b/cp-feedback.php
@@ -60 +60 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 DESERIALIZE — `cp-full-stats.inc.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-full-stats.inc.php
+++ b/cp-full-stats.inc.php
@@ -40 +40 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($item->posted_data);
```

### 🟡 DESERIALIZE — `cp-main-class.inc.php:1122` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -1122 +1122 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($myrows[$i]->posted_data);
```

### 🟡 SQLI — `cp-main-class.inc.php:1831` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -1831 +1831 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("ALTER TABLE {$tab} CHANGE {$name} {$name} {$type} COLLATE `{$target_charset}`");
```

### 🟡 DESERIALIZE — `cp-main-class.inc.php:2144` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -2144 +2144 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($item->posted_data);
```

## Cross-verified false positives

### ⚫ SQLI — `cp-admin-int-list.inc.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -76 +76 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query( $wpdb->prepare('UPDATE `'.$wpdb->prefix.$this->table_items.'` SET form_name=%s WHERE id=%d', sanitize_text_field($_GET["name"]), intval($_GET['u'])) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -81 +81 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.$this->table_items.'` WHERE id=%d', intval($_GET['d'])) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -86 +86 @@
-    $myrows = $wpdb->get_row( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix.$this->table_items." WHERE id=%d", intval($_GET['c'])) , ARRAY_A);    
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
+    $myrows = $wpdb->get_row( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix.$this->table_items." WHERE id=%d", intval($_GET['c'])) , ARRAY_A);
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -52 +52 @@
-        $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id=%d', intval($_GET['c'.$i])) );       
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+        $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id=%d', intval($_GET['c'.$i])) );
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -68 +68 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
     $myrows = $wpdb->get_results( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix.$this->table_messages." WHERE id=%d", intval($_GET['lu'])) );
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -72 +72 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query( $wpdb->prepare('UPDATE `'.$wpdb->prefix.$this->table_messages.'` SET posted_data=%s WHERE id=%d', serialize($params), intval($_GET['lu'])) );
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -79 +79 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id=%d', intval($_GET['ld'])) );
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -134 +134 @@
+    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
     <?php if ($message && !isset($_GET['ud'])) echo "<div id='setting-error-settings_updated' class='updated notice is-dismissible'><p><strong>".esc_html($message)."</strong></p></div>"; ?>
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -141 +141 @@
+         // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
          var url = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&ud=' + id + '&status=' + encodeURIComponent(status) + '&r=' + Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -166 +166 @@
+         // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
          var url = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&status=' + status + '&lu=' + id + '&r=' + Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -190 +190 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             var url = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&resend='+id+'&r='+Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -211 +211 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             var url = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&ld='+id+'&r='+Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -241 +241 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 document.location = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&del=all&anonce=<?php echo esc_js($nonce); ?>&r='+Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -278 +278 @@
+                // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="search" name="search" placeholder="<?php esc_attr_e('Search...','wp-time-slots-booking-form'); ?>" value="<?php echo esc_attr((!empty($_GET["search"])?sanitize_text_field($_GET["search"]):'')); ?>">
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -279 +279 @@
+                // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
                 <input autocomplete="off" type="date" id="dfrom" name="dfrom" placeholder="<?php esc_attr_e('From','wp-time-slots-booking-form'); ?>" value="<?php echo esc_attr((!empty($_GET["dfrom"])?sanitize_text_field($_GET["dfrom"]):'')); ?>" size="10">
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -280 +280 @@
+                // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
                 <input autocomplete="off" type="date" id="dto" name="dto" placeholder="<?php esc_attr_e('To','wp-time-slots-booking-form'); ?>" value="<?php echo esc_attr((!empty($_GET["dto"])?sanitize_text_field($_GET["dto"]):'')); ?>" size="10">
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -352 +352 @@
+            // FIX: esc_html( $_GET["cal"] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="cal" value="<?php echo intval($_GET["cal"]); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -204 +204 @@
+		// FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label><?php esc_html_e('Search for','wp-time-slots-booking-form'); ?>:</label> <input type="text" name="search" value="<?php echo esc_attr( (!empty($_GET["search"])?sanitize_text_field($_GET["search"]):'')); ?>">&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -205 +205 @@
+		// FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label><?php esc_html_e('From','wp-time-slots-booking-form'); ?>:</label> <input autocomplete="off" type="text" id="dfrom" name="dfrom" value="<?php echo esc_attr((!empty($_GET["dfrom"])?sanitize_text_field($_GET["dfrom"]):'')); ?>" >&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -206 +206 @@
-		<nobr><label><?php esc_html_e('To','wp-time-slots-booking-form'); ?>:</label> <input autocomplete="off" type="text" id="dto" name="dto" value="<?php echo esc_attr((!empty($_GET["dto"])?sanitize_text_field($_GET["dto"]):'')); ?>" >&nbsp;&nbsp;</nobr>		
+		// FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
+		<nobr><label><?php esc_html_e('To','wp-time-slots-booking-form'); ?>:</label> <input autocomplete="off" type="text" id="dto" name="dto" value="<?php echo esc_attr((!empty($_GET["dto"])?sanitize_text_field($_GET["dto"]):'')); ?>" >&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -280 +280 @@
+         // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="search" value="<?php echo esc_attr((!empty($_GET["search"])?sanitize_text_field($_GET["search"]):'')); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -281 +281 @@
+         // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="dfrom" value="<?php echo esc_attr((!empty($_GET["dfrom"])?sanitize_text_field($_GET["dfrom"]):'')); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -282 +282 @@
+         // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="dto" value="<?php echo esc_attr((!empty($_GET["dto"])?sanitize_text_field($_GET["dto"]):'')); ?>" />
```

### ⚫ XSS — `cp-admin-int-schedule.inc.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-schedule.inc.php
+++ b/cp-admin-int-schedule.inc.php
@@ -58 +58 @@
+		// FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label><?php esc_html_e('From','wp-time-slots-booking-form'); ?>:</label> <input autocomplete="off" type="text" id="dfrom" name="dfrom" value="<?php if (!empty($_GET["dfrom"])) echo esc_attr(@$_GET["dfrom"]); ?>" >&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-schedule.inc.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-schedule.inc.php
+++ b/cp-admin-int-schedule.inc.php
@@ -59 +59 @@
+		// FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label><?php esc_html_e('To','wp-time-slots-booking-form'); ?>:</label> <input autocomplete="off" type="text" id="dto" name="dto" value="<?php if (!empty($_GET["dto"])) echo esc_attr(@$_GET["dto"]); ?>" >&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-schedule.inc.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-schedule.inc.php
+++ b/cp-admin-int-schedule.inc.php
@@ -60 +60 @@
+        // FIX: esc_html( $_GET["searchfor"] )   /* or esc_attr / wp_kses_post depending on context */
         <nobr><label><?php esc_html_e('Search for','wp-time-slots-booking-form'); ?>:</label> <input type="text" id="searchfor" name="searchfor" value="<?php if (!empty($_GET["searchfor"])) echo esc_attr(@$_GET["searchfor"]); ?>" >
```

### ⚫ XSS — `cp-admin-int-schedule.inc.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-schedule.inc.php
+++ b/cp-admin-int-schedule.inc.php
@@ -63 +63 @@
+         // FIX: esc_html( $_GET["paid"] )   /* or esc_attr / wp_kses_post depending on context */
          <option value="1" <?php if (!empty($_GET["paid"]) && @$_GET["paid"]) echo ' selected'; ?>><?php esc_html_e('Paid only','wp-time-slots-booking-form'); ?></option>
```

### ⚫ XSS — `cp-publish-wizzard.inc.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-publish-wizzard.inc.php
+++ b/cp-publish-wizzard.inc.php
@@ -68 +68 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <button class="button button-primary cpmvcontainer" type="button" id="nextBtn" onclick="window.open('?page=cp_timeslotsbooking&cal=<?php echo intval($this->get_param("cptimeslotsbk_id")); ?>');">Edit the booking form settings and calendar availability</button>
```

### ⚫ XSS — `cp_admin_int_edition.inc.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp_admin_int_edition.inc.php
+++ b/cp_admin_int_edition.inc.php
@@ -35 +35 @@
+// FIX: esc_html( $_GET["item"] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="cfwpp_edit" type="hidden" value="<?php echo esc_attr($_GET["item"]); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-time-slots-booking-form
Version:         1.2.53
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 29
Root Cause:      $params = unserialize($myrows[0]->posted_data);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
