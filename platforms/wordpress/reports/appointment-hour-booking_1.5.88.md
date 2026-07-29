# Vulnerability Scan Report — `appointment-hour-booking` v1.5.88

- Generated: 2026-07-29 00:08:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `62d84924d189d96f5095c5718b48e74112a2525628613d13dd7600f82495ecf6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| ⚫ likely_false_positive | 31 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `cp-admin-int-message-list.inc.php:400` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -400 +400 @@
+// FIX: json_decode($posted_data) OR unserialize($posted_data, ['allowed_classes' => false])
 $posted_data = unserialize($events[$i]->posted_data);
```

### 🟡 SSRF — `cp-feedback.php:60` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-feedback.php
+++ b/cp-feedback.php
@@ -60 +60 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 DESERIALIZE — `cp-full-stats.inc.php:38` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-full-stats.inc.php
+++ b/cp-full-stats.inc.php
@@ -38 +38 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($item->posted_data);
```

### 🟡 DESERIALIZE — `cp-main-class.inc.php:1451` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -1451 +1451 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($myrows[$i]->posted_data);
```

### 🟡 DESERIALIZE — `cp-main-class.inc.php:2681` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -2681 +2681 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($item->posted_data);
```

### 🟡 DESERIALIZE — `cp-main-class.inc.php:2810` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -2810 +2810 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($item->posted_data);
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `cp-admin-int-message-list.inc.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -62 +62 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($myrows[0]->posted_data);
```

### ⚫ DESERIALIZE — `cp-admin-int-report.inc.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -100 +100 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($item->posted_data);
```

### ⚫ SQLI — `cp-main-class.inc.php:2414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -2414 +2414 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("ALTER TABLE `".$this->sanitizeTableName($tab)."` CHANGE `".$this->sanitizeTableName($name)."` `".$this->sanitizeTableName($name)."` ".$this->sanitizeTableName($type)." COLLATE `".$this->sanitizeTableName($target_charset)."`"); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `banner.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/banner.php
+++ b/banner.php
@@ -33 +33 @@
+					// FIX: esc_html( $codepeople_promote_banner_plugins[sanitize_key($_POST['codepeople_promote_banner_plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 					print '<script>document.location.href="'.esc_js($codepeople_promote_banner_plugins[sanitize_key($_POST['codepeople_promote_banner_plugin'])]['plugin_url']).'";</script>';
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -74 +74 @@
-    $wpdb->query( $wpdb->prepare('UPDATE `'.$wpdb->prefix.'cpappbk_forms` SET form_name=%s WHERE id=%d', sanitize_text_field($_GET["name"]), sanitize_text_field($_GET['u'])) ); 
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( $wpdb->prepare('UPDATE `'.$wpdb->prefix.'cpappbk_forms` SET form_name=%s WHERE id=%d', sanitize_text_field($_GET["name"]), sanitize_text_field($_GET['u'])) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -80 +80 @@
-    $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.'cpappbk_forms` WHERE id=%d', sanitize_text_field($_GET['d'])) ); 
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.'cpappbk_forms` WHERE id=%d', sanitize_text_field($_GET['d'])) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -85 +85 @@
-    $myrows = $wpdb->get_row( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix."cpappbk_forms WHERE id=%d", sanitize_text_field($_GET['c']) ) , ARRAY_A); 
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
+    $myrows = $wpdb->get_row( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix."cpappbk_forms WHERE id=%d", sanitize_text_field($_GET['c']) ) , ARRAY_A);
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -44 +44 @@
-        $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.'cpappbk_messages` WHERE id=%d', sanitize_text_field($_GET['c'.$i])) ); 
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+        $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.'cpappbk_messages` WHERE id=%d', sanitize_text_field($_GET['c'.$i])) );
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -61 +61 @@
-    $myrows = $wpdb->get_results( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix."cpappbk_messages WHERE id=%d", sanitize_text_field($_GET['lu'])) ); 
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
+    $myrows = $wpdb->get_results( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix."cpappbk_messages WHERE id=%d", sanitize_text_field($_GET['lu'])) );
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -65 +65 @@
-    $wpdb->query( $wpdb->prepare('UPDATE `'.$wpdb->prefix.'cpappbk_messages` SET posted_data=%s WHERE id=%d', serialize($params), sanitize_text_field($_GET['lu'])) ); 
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( $wpdb->prepare('UPDATE `'.$wpdb->prefix.'cpappbk_messages` SET posted_data=%s WHERE id=%d', serialize($params), sanitize_text_field($_GET['lu'])) );
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -72 +72 @@
-    $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.'cpappbk_messages` WHERE id=%d', sanitize_text_field($_GET['ld'])) ); 
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.'cpappbk_messages` WHERE id=%d', sanitize_text_field($_GET['ld'])) );
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -86 +86 @@
+       // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
        document.location = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&schedule=1&cal=<?php echo intval($_GET["cal"]); ?>#sb<?php echo intval($_GET["ud"]).'_'.intval($_GET["udidx"]); ?>';
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -154 +154 @@
+    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
     <?php if ($message && !isset($_GET['ud'])) echo "<div id='setting-error-settings_updated' class='updated notice is-dismissible'><p><strong>".esc_html($message)."</strong></p></div>"; ?>
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -161 +161 @@
+         // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
          var url = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&ud=' + id + '&status=' + encodeURIComponent(status) + '&r=' + Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -186 +186 @@
+         // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
          var url = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&status=' + status + '&lu=' + id + '&r=' + Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -210 +210 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             var url = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&resend='+id+'&r='+Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -231 +231 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             var url = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&ld='+id+'&r='+Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -261 +261 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 document.location = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&del=all&anonce=<?php echo esc_js($nonce); ?>&r='+Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -302 +302 @@
+                // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
                 <input  type="search" name="search" placeholder="<?php esc_attr_e('Search...','appointment-hour-booking'); ?>" value="<?php echo esc_attr((!empty($_GET["search"])?sanitize_text_field($_GET["search"]):'')); ?>">
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -303 +303 @@
+                // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
                 <input autocomplete="off" type="date" id="dfrom" name="dfrom" placeholder="<?php esc_attr_e('From','appointment-hour-booking'); ?>" value="<?php echo esc_attr((!empty($_GET["dfrom"])?sanitize_text_field($_GET["dfrom"]):'')); ?>" size="10">
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -304 +304 @@
+                // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
                 <input autocomplete="off" type="date" id="dto" name="dto" placeholder="<?php esc_attr_e('To','appointment-hour-booking'); ?>" value="<?php echo esc_attr((!empty($_GET["dto"])?sanitize_text_field($_GET["dto"]):'')); ?>" size="10">
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -379 +379 @@
+            // FIX: esc_html( $_GET["cal"] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="cal" value="<?php echo intval($_GET["cal"]); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -218 +218 @@
+		// FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label><?php esc_html_e('Search for','appointment-hour-booking'); ?>:</label> <input type="text" name="search" value="<?php echo esc_attr( (!empty($_GET["search"])?sanitize_text_field($_GET["search"]):'')); ?>">&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -219 +219 @@
+		// FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label><?php esc_html_e('From','appointment-hour-booking'); ?>:</label> <input autocomplete="off" type="text" id="dfrom" name="dfrom" value="<?php echo esc_attr((!empty($_GET["dfrom"])?sanitize_text_field($_GET["dfrom"]):'')); ?>" >&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -220 +220 @@
-		<nobr><label><?php esc_html_e('To','appointment-hour-booking'); ?>:</label> <input autocomplete="off" type="text" id="dto" name="dto" value="<?php echo esc_attr((!empty($_GET["dto"])?sanitize_text_field($_GET["dto"]):'')); ?>" >&nbsp;&nbsp;</nobr>		
+		// FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
+		<nobr><label><?php esc_html_e('To','appointment-hour-booking'); ?>:</label> <input autocomplete="off" type="text" id="dto" name="dto" value="<?php echo esc_attr((!empty($_GET["dto"])?sanitize_text_field($_GET["dto"]):'')); ?>" >&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -294 +294 @@
+         // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="search" value="<?php echo esc_attr((!empty($_GET["search"])?sanitize_text_field($_GET["search"]):'')); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -295 +295 @@
+         // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="dfrom" value="<?php echo esc_attr((!empty($_GET["dfrom"])?sanitize_text_field($_GET["dfrom"]):'')); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -296 +296 @@
+         // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="dto" value="<?php echo esc_attr((!empty($_GET["dto"])?sanitize_text_field($_GET["dto"]):'')); ?>" />
```

### ⚫ XSS — `cp-admin-int-schedule.inc.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-schedule.inc.php
+++ b/cp-admin-int-schedule.inc.php
@@ -90 +90 @@
+         // FIX: esc_html( $_GET["paid"] )   /* or esc_attr / wp_kses_post depending on context */
          <option value="1" <?php if (!empty($_GET["paid"])) echo ' selected'; ?>><?php esc_html_e('Paid only','appointment-hour-booking'); ?></option>
```

### ⚫ XSS — `cp-main-class.inc.php:503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -503 +503 @@
-     document.location = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&ud='+id+'&status='+status+'&udidx='+(item-1)+'&or=shlist&r='+Math.random();    
+     // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+     document.location = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&anonce=<?php echo esc_js($nonce); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&ud='+id+'&status='+status+'&udidx='+(item-1)+'&or=shlist&r='+Math.random();
```

### ⚫ XSS — `cp-publish-wizzard.inc.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-publish-wizzard.inc.php
+++ b/cp-publish-wizzard.inc.php
@@ -66 +66 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <button class="button button-primary cpmvcontainer" type="button" id="nextBtn" onclick="window.open('?page=cp_apphourbooking&cal=<?php echo intval($this->get_param("cpapphourbk_id")); ?>');"><?php esc_html_e('Edit the booking form settings and calendar availability','appointment-hour-booking'); ?></button>
```

---

```
======================================
Round Summary

Target:          appointment-hour-booking
Version:         1.5.88
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 31
Root Cause:      $posted_data = unserialize($events[$i]->posted_data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
