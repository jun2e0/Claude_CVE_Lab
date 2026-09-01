# Vulnerability Scan Report — `wpappninja` v11.80

- Generated: 2026-09-01 04:58:25Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e10495ed8638372879d9ebf289af53bfff5f852beaf9e9913802bd86deccce6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 20 |
| 🟡 likely_true_positive_semgrep | 14 |
| 🔶 axis_review | 18 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 19 |
| ⚪ needs_review | 26 |
| ⚫ likely_false_positive | 52 |

> Knowledge base has 131 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/admin/ui/home.php:132` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -132 +132 @@
+    // FIX: esc_html( $hash )   /* or esc_attr / wp_kses_post depending on context */
     box-shadow: 0 0 2px #eee;" src="https://wpmobile.app/?rand=<?php echo uniqid();?>&hash=<?php echo $hash;?>&v=<?php echo WPAPPNINJA_VERSION;?>&lang=<?php echo $langiframe; ?>&from_wp_website=<?php echo urlencode(get_bloginfo('url') . '/');?>"></iframe>
```

### 🟠 XSS — `inc/admin/ui/home.php:353` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -353 +353 @@
+    // FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
     text-align: left;" onclick="document.location = '?page=<?php echo WPAPPNINJA_SLUG;?>';" class="wpappninja_item last <?php if ($menu_current == 'settings' && !isset($_GET['onlymenu'])){echo 'wpappninja_item_current';}?>"><span style="font-size:15px" class="dashicons dashicons-admin-settings"></span> <?php _e('Settings', 'wpappninja');echo $error_message;?></div>
```

### 🟠 OPTIONS_WRITE — `inc/admin/ui/stats.php:14` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/stats.php
+++ b/inc/admin/ui/stats.php
@@ -14 +14 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('wpmobileapp_disable_stats', $_POST['wpappninja_disable_stats']);
```

### 🟠 HEADER_INJECTION — `inc/common/deeplinking.php:171` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -171 +171 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['wpmobileapp_locale'] )
 			setcookie( "WPAPPNINJA_LOCALE", strtolower($_GET['wpmobileapp_locale']), time() + 864000, COOKIEPATH, COOKIE_DOMAIN);
```

### 🟠 HEADER_INJECTION — `inc/common/deeplinking.php:207` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -207 +207 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_X_WPAPPNINJA_DEMO'] )
 			setcookie( "HTTP_X_WPAPPNINJA_DEMO", $_SERVER['HTTP_X_WPAPPNINJA_DEMO'], time() + 864000, COOKIEPATH, COOKIE_DOMAIN);
```

### 🟠 HEADER_INJECTION — `inc/common/deeplinking.php:218` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -218 +218 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_X_WPAPPNINJA'] )
 			setcookie( "HTTP_X_WPAPPNINJA", $_SERVER['HTTP_X_WPAPPNINJA'], time() + 864000, COOKIEPATH, COOKIE_DOMAIN );
```

### 🟠 XSS — `inc/functions/appify.php:542` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/functions/appify.php
+++ b/inc/functions/appify.php
@@ -542 +542 @@
+  // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
   <div id="root" class="wpmobile-<?php the_ID(); ?> wpmobile-<?php echo md5($_SERVER['REQUEST_URI']);?> framework7-root">
```

### 🟠 OPTIONS_WRITE — `inc/functions/check.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/functions/check.php
+++ b/inc/functions/check.php
@@ -62 +62 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('wpappninja_nb_downloads', round($_GET['pack']));
```

### 🟠 OPTIONS_WRITE — `inc/functions/healme.php:75` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/functions/healme.php
+++ b/inc/functions/healme.php
@@ -75 +75 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('wpappninja_bypass_notif', $_GET['bypass']);
```

### 🟠 XSS — `inc/functions/seo.php:77` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/functions/seo.php
+++ b/inc/functions/seo.php
@@ -77 +77 @@
+        // FIX: esc_html( $scheme )   /* or esc_attr / wp_kses_post depending on context */
         echo '<meta property="al:ios:url" content="' . $scheme . '://' . $uri . '" />' . PHP_EOL;
```

### 🟠 XSS — `inc/functions/seo.php:80` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/functions/seo.php
+++ b/inc/functions/seo.php
@@ -80 +80 @@
+        // FIX: esc_html( $ios )   /* or esc_attr / wp_kses_post depending on context */
         echo '<meta name="apple-itunes-app" content="app-id=' . $ios . ', app-argument=' . $scheme . '://' . $uri . '" />' . PHP_EOL;
```

### 🟠 XSS — `inc/functions/seo.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/functions/seo.php
+++ b/inc/functions/seo.php
@@ -83 +83 @@
+        // FIX: esc_html( $scheme )   /* or esc_attr / wp_kses_post depending on context */
         echo '<meta name="twitter:app:url:iphone" content="' . $scheme . '://' . $uri . '" />' . PHP_EOL;
```

### 🟠 XSS — `inc/functions/seo.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/functions/seo.php
+++ b/inc/functions/seo.php
@@ -86 +86 @@
+        // FIX: esc_html( $scheme )   /* or esc_attr / wp_kses_post depending on context */
         echo '<meta name="twitter:app:url:ipad" content="' . $scheme . '://' . $uri . '" />' . PHP_EOL;
```

### 🟠 XSS — `inc/functions/seo.php:92` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/functions/seo.php
+++ b/inc/functions/seo.php
@@ -92 +92 @@
+        // FIX: esc_html( $scheme )   /* or esc_attr / wp_kses_post depending on context */
         echo '<meta property="al:android:url" content="' . $scheme . '://' . $uri . '" />' . PHP_EOL;
```

### 🟠 XSS — `inc/functions/seo.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/functions/seo.php
+++ b/inc/functions/seo.php
@@ -97 +97 @@
+        // FIX: esc_html( $scheme )   /* or esc_attr / wp_kses_post depending on context */
         echo '<meta name="twitter:app:url:googleplay" content="' . $scheme . '://' . $uri . '" />' . PHP_EOL;
```

### 🟠 HEADER_INJECTION — `inc/functions/shortcodes.php:482` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -482 +482 @@
+        // FIX: strip CR/LF and sanitize before header( $_GET['WPMOBILE_LOCALE'] )
         setcookie("WPAPPNINJA_LOCALE", $_GET['WPMOBILE_LOCALE'], time() + 300 * DAY_IN_SECONDS, COOKIEPATH, COOKIE_DOMAIN);
```

### 🟠 XSS — `inc/functions/shortcodes.php:1486` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -1486 +1486 @@
+	// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="next page-numbers" href="<?php echo $url;?>&offset=<?php echo ($offset+intval(get_wpappninja_option('listnb', 10)));?>">Suivant »</a>	</div>
```

### 🟠 XSS — `inc/functions/shortcodes.php:1588` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -1588 +1588 @@
+	// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="next page-numbers" href="<?php echo $url;?>&offset=<?php echo ($offset+intval(get_wpappninja_option('listnb', 10)));?>">Suivant »</a>	</div>
```

### 🟠 XSS — `themes/wpappninja-full/header.php:228` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/themes/wpappninja-full/header.php
+++ b/themes/wpappninja-full/header.php
@@ -228 +228 @@
+  // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
   <div id="root" class="wpmobile-<?php the_ID(); ?> wpmobile-<?php echo md5($_SERVER['REQUEST_URI']);?> framework7-root">
```

### 🟠 OPEN_REDIRECT — `wpappninja.php:165` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wpappninja.php
+++ b/wpappninja.php
@@ -165 +165 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 			wp_redirect( $url, 301 );
```

### 🟡 XSS — `inc/admin/ui/adserver.php:313` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/adserver.php
+++ b/inc/admin/ui/adserver.php
@@ -313 +313 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<br/><h2>'.__('Schedule', 'wpappninja').'</h2>
```

### 🟡 XSS — `inc/admin/ui/publish.php:309` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -309 +309 @@
+// FIX: esc_html( $app_logo )   /* or esc_attr / wp_kses_post depending on context */
 <div style="float:left;margin-left:35px;"><img src="<?php echo $app_logo;?>" style="width:128px;height:128px;border-radius:15px;background:<?php echo $app_ios_background;?>" /></div>
```

### 🟡 XSS — `inc/admin/ui/publish.php:313` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -313 +313 @@
+// FIX: esc_html( $app_store_text )   /* or esc_attr / wp_kses_post depending on context */
 <span style="font-size:12px;"><?php echo nl2br($app_store_text);?></span><br/><br/>
```

### 🟡 XSS — `inc/admin/ui/publish.php:321` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -321 +321 @@
+// FIX: esc_html( $app_store_category )   /* or esc_attr / wp_kses_post depending on context */
 <i><?php echo __('Category:', 'wpappninja').' <b>' . $app_store_category . '</b> &bull; ' . __('Keywords:', 'wpappninja').' <b>'.$app_store_keywords.'</b>';?></i>
```

### 🟡 XSS — `inc/admin/ui/publish.php:329` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -329 +329 @@
+// FIX: esc_html( $app_theme_primary )   /* or esc_attr / wp_kses_post depending on context */
 <div class="mini_android"><div class="mini_android_toolbar" style="background:<?php echo $app_theme_primary;?>"></div><div class="mini_android_bubble" style="background:<?php echo $app_theme_accent;?>"></div></div></div>
```

### 🟡 XSS — `inc/admin/ui/publish.php:335` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -335 +335 @@
+// FIX: esc_html( $app_user_mail )   /* or esc_attr / wp_kses_post depending on context */
 <div style="float:left"><?php echo get_avatar( $app_user_mail , 55 );?></div>
```

### 🟡 XSS — `inc/admin/ui/publish.php:368` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -368 +368 @@
+// FIX: esc_html( $app_name )   /* or esc_attr / wp_kses_post depending on context */
 <input name="wpappninja[app][name]" type="text" id="wpappninja_name_count_" maxlength="30" value="<?php echo $app_name;?>" required /><br/><span id="wpappninja_name_count"></span>
```

### 🟡 XSS — `inc/admin/ui/publish.php:392` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -392 +392 @@
+// FIX: esc_html( $app_logo )   /* or esc_attr / wp_kses_post depending on context */
 <div style="float:left;margin-left:35px;"><img class="wpapp_logo_place" src="<?php echo $app_logo;?>" style="width:128px;height:128px;border-radius:35px;background:<?php echo $app_ios_background;?>" id="wpapp_back_logo" /></div>
```

### 🟡 XSS — `inc/admin/ui/publish.php:406` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -406 +406 @@
+// FIX: esc_html( $app_ios_background )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="wpappninja[app][ios_background]" value="<?php echo $app_ios_background;?>" class="wpapp-color-picker-logo" />
```

### 🟡 XSS — `inc/admin/ui/publish.php:444` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/publish.php
+++ b/inc/admin/ui/publish.php
@@ -444 +444 @@
+// FIX: esc_html( $app_theme_primary )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="wpappninja[app][theme][primary]" value="<?php echo $app_theme_primary;?>"  />
```

### 🟡 XSS — `inc/admin/ui/push.php:517` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -517 +517 @@
+// FIX: esc_html( $icon )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="position:relative;    margin-bottom: 15px;">' . $icon . ' ' . $stats . ' ' . sprintf($avant, human_time_diff( $obj->send_date, current_time('timestamp') )) . ' ('.date_i18n(get_option('date_format') . ' @ ' . get_option('time_format'), $obj->send_date).')
```

### 🟡 XSS — `inc/admin/ui/push.php:521` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -521 +521 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="pushpreview pushpreview_block" style="width: 500px;border: 1px solid #eee;box-shadow: inset 0 0 5px #eee;">
```

### 🟡 XSS — `inc/admin/ui/push.php:528` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -528 +528 @@
+// FIX: esc_html( $image )   /* or esc_attr / wp_kses_post depending on context */
 if ($image != '' && $image != " ") {echo '<div class="pushpreview_image" style="background-image:url('.$image.')"></div>';}
```

### 🟡 XSS — `inc/admin/ui/push.php:534` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -534 +534 @@
+// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 echo '<textarea style="font-family: Courier New;background: #333;color: white;font-size:11px;width:100%;height:90px;" >'.strip_tags(preg_replace('#<br/>#', "\r\n", $obj->log)).'</textarea>';
```

### 🟢 XSS — `inc/admin/ui/pwa.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -145 +145 @@
+// FIX: esc_html( $pwa_data['name'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="wpappninja_progressive_app[name]" value="<?php echo $pwa_data['name'];?>" />
```

### 🟢 XSS — `inc/admin/ui/pwa.php:159` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -159 +159 @@
+// FIX: esc_html( $pwa_data['logo'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<img src="' . $pwa_data['logo'] . '" width="128" height="128" class="wpapp_logo_place" />';
```

### 🟢 XSS — `inc/admin/ui/pwa.php:163` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -163 +163 @@
+// FIX: esc_html( $pwa_data['logo'] )   /* or esc_attr / wp_kses_post depending on context */
 <input id="blog_logo" name="wpappninja_progressive_app[logo]" type="text" value="<?php echo $pwa_data['logo'];?>" required style="display:none" />
```

### 🟢 XSS — `inc/admin/ui/pwa.php:178` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -178 +178 @@
+// FIX: esc_html( $pwa_data['color'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" class="wpapp-color-picker-primary" name="wpappninja_progressive_app[color]" value="<?php echo $pwa_data['color'];?>" />
```

### 🟢 XSS — `inc/admin/ui/pwa.php:195` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -195 +195 @@
+// FIX: esc_html( $pwa_data['homepage'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" id="wpappninja_push_link" name="wpappninja_progressive_app[homepage]" value="<?php echo $pwa_data['homepage'];?>" /> <a href="#" onclick="wpappninja_open_editor();return false"><?php _e('Select page', 'wpappninja');?></a>
```

### 🟢 XSS — `inc/admin/ui/pwa.php:209` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -209 +209 @@
+// FIX: esc_html( $pwa_data['pages'] )   /* or esc_attr / wp_kses_post depending on context */
 <textarea rows="10" name="wpappninja_progressive_app[pages]"><?php echo $pwa_data['pages'];?></textarea>
```

### 🟢 XSS — `inc/admin/ui/pwa.php:217` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -217 +217 @@
+// FIX: esc_html( $pwa_data['version'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="wpappninja_progressive_app[version]" value="<?php echo ($pwa_data['version'] + 1);?>" />
```

### 🟢 OPTIONS_WRITE — `inc/admin/ui/stats.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/stats.php
+++ b/inc/admin/ui/stats.php
@@ -79 +79 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( WPAPPNINJA_SLUG, $options );
```

### 🟢 OPTIONS_WRITE — `inc/admin/ui/stats.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/stats.php
+++ b/inc/admin/ui/stats.php
@@ -86 +86 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( WPAPPNINJA_SLUG, $options );
```

### 🟢 OPTIONS_WRITE — `inc/api/rewrite.php:187` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/api/rewrite.php
+++ b/inc/api/rewrite.php
@@ -187 +187 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( WPAPPNINJA_SLUG, $options );
```

### 🔵 XSS — `inc/admin/ui/adserver.php:236` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/adserver.php
+++ b/inc/admin/ui/adserver.php
@@ -236 +236 @@
+			// FIX: esc_html( $_POST['wpappninja_adserver_editid'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form <?php if (!isset($_POST['wpappninja_adserver_editid'])) {echo 'style="display:none"';}?> action="" method="post" id="wpappninjaadserver_insert">
```

### 🔵 XSS — `inc/admin/ui/adserver.php:276` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/adserver.php
+++ b/inc/admin/ui/adserver.php
@@ -276 +276 @@
+					// FIX: esc_html( $adID )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="hidden" name="wpappninja_ad_id" value="'.$adID.'" />
```

### 🔵 XSS — `inc/admin/ui/menu.php:371` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -371 +371 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_HOME_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'home' || $menu_current == 'newhome'){echo 'wpapp_menu_admin_current';}?>"><span class="dashicons dashicons-dashboard"></span> <?php _e('Dashboard', 'wpappninja');?></div>
```

### 🔵 XSS — `inc/admin/ui/menu.php:372` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -372 +372 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_PREVIEW_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'preview'){echo 'wpapp_menu_admin_current';}?>"><span class="dashicons dashicons-smartphone"></span> <?php _e('Preview', 'wpappninja');?></div>
```

### 🔵 XSS — `inc/admin/ui/menu.php:376` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -376 +376 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_PUBLISH_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'publish' || $menu_current == 'theme' || ($menu_current == 'settings' && isset($_GET['onlymenu'])) || $menu_current == 'auto' || ($menu_current == 'settings' && isset($_GET['onlymenu_trad']))){echo 'wpapp_menu_admin_current';}?>"><span class="dashicons dashicons-admin-generic"></span> <?php _e('Configuration', 'wpappninja');?></div>
```

### 🔵 XSS — `inc/admin/ui/menu.php:379` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -379 +379 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_STATS_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'stats'){echo 'wpapp_menu_admin_current';}?>"><span class="dashicons dashicons-chart-area"></span> <?php _e('Statistics', 'wpappninja');?></div>
```

### 🔵 XSS — `inc/admin/ui/menu.php:380` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -380 +380 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_PUSH_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'push'){echo 'wpapp_menu_admin_current';}?>"><span class="dashicons dashicons-format-status"></span> <?php _e('Push notifications', 'wpappninja');?></div>
```

### 🔵 XSS — `inc/admin/ui/menu.php:383` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -383 +383 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_QRCODE_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'qrcode'){echo 'wpapp_menu_admin_current';}?>"><span class="dashicons dashicons-camera"></span> <?php _e('QR Code', 'wpappninja');?></div>
```

### 🔵 XSS — `inc/admin/ui/menu.php:384` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -384 +384 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_ADSERVER_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'adserver'){echo 'wpapp_menu_admin_current';}?>"><span class="dashicons dashicons-megaphone"></span> <?php _e('Advertising', 'wpappninja');?></div>
```

### 🔵 XSS — `inc/admin/ui/push.php:547` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -547 +547 @@
+				// FIX: esc_html( $nb_page )   /* or esc_attr / wp_kses_post depending on context */
 				if ($nb_page > 0 && $limit > 0) {echo '<a href="'.admin_url('admin.php?page=' . WPAPPNINJA_PUSH_SLUG . '&postID&limit='.($limit-1)).'">&lt; '.__('Previous', 'wpappninja').'</a> &nbsp;&nbsp;&nbsp; ';}
```

### 🔵 XSS — `inc/admin/ui/push.php:549` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -549 +549 @@
+					// FIX: esc_html( $limit )   /* or esc_attr / wp_kses_post depending on context */
 					if ($limit == $i) {echo '<strong>';}
```

### 🔵 XSS — `inc/admin/ui/push.php:551` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -551 +551 @@
+					// FIX: esc_html( $limit )   /* or esc_attr / wp_kses_post depending on context */
 					if ($limit == $i) {echo '</strong>';}
```

### 🔵 XSS — `inc/admin/ui/push.php:553` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -553 +553 @@
+				// FIX: esc_html( $nb_page )   /* or esc_attr / wp_kses_post depending on context */
 				if ($nb_page > 0 && $limit + 1 < $nb_page) {echo ' &nbsp;&nbsp;&nbsp; <a href="'.admin_url('admin.php?page=' . WPAPPNINJA_PUSH_SLUG . '&postID&limit='.($limit+1)).'">'.__('Next', 'wpappninja').' &gt;</a> &nbsp;&nbsp;&nbsp; ';}
```

### 🔵 OPTIONS_WRITE — `inc/admin/ui/pwa.php:14` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -14 +14 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('wpappninja_pwa_home', $_POST['wpappninja_pwa_menu']);
```

### 🔵 OPTIONS_WRITE — `inc/admin/ui/pwa.php:21` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/pwa.php
+++ b/inc/admin/ui/pwa.php
@@ -21 +21 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('wpappninja_progressive_app', $_POST['wpappninja_progressive_app']);
```

### 🔵 XSS — `inc/admin/ui/theme.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -229 +229 @@
+// FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
 <h2 style=" <?php if (!isset($_GET['theme']) && get_wpappninja_option('nomoreqrcode') != '0') {echo ' display:none;';} ?><?php if (!isset($_GET['theme']) && get_wpappninja_option('nomoreqrcode') != '1') {echo ' display:none;';} ?> <?php if (get_wpappninja_option('nomoretheme') == '1_0') {echo "display:none;";} ?>background: #f5f5f5;padding: 15px;cursor: pointer;" onclick="jQuery('#wpappninja_section_<?php echo $section;?>').toggle()"><span class="dashicons dashicons-arrow-down-alt2"></span> <?php _e('Theme', 'wpappninja');?></h2>
```

### 🔵 XSS — `inc/admin/ui/theme.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -230 +230 @@
+// FIX: esc_html( $section )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wpappninja_div" id="wpappninja_section_<?php echo $section;?>" style="<?php if (!isset($_GET['theme']) && get_wpappninja_option('nomoreqrcode') != '1') {echo ' display:none;';} ?>">
```

### 🔵 XSS — `inc/admin/ui/theme.php:232` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -232 +232 @@
+// FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wpappninja-builder" style="<?php if (!isset($_GET['theme']) && get_wpappninja_option('nomoreqrcode') != '0') {echo ' display:none;';} ?>">
```

### 🔵 AUTH_BYPASS — `inc/functions/shortcodes.php:217` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_set_current_user, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -217 +217 @@
+		// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 		wp_set_current_user($return, $user);
```

### ⚪ LFI — `inc/admin/ui/home.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -65 +65 @@
+        // FIX: use an allowlist; validate_file($menu_current) and restrict to a known base dir
         <?php $menu_current = 'newhome';require( WPAPPNINJA_ADMIN_UI_PATH   . 'menu.php' );
```

### ⚪ LFI — `inc/admin/ui/home.php:195` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -195 +195 @@
+        // FIX: use an allowlist; validate_file($menu_current) and restrict to a known base dir
         <?php $menu_current = 'home';require( WPAPPNINJA_ADMIN_UI_PATH   . 'menu.php' ); ?>
```

### ⚪ XSS — `inc/admin/ui/home.php:333` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -333 +333 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div style="width: 119px;height: 79px;" onclick="document.location = '?page=<?php echo WPAPPNINJA_PUBLISH_SLUG;?>';" class="wpappninja_item <?php if ($menu_current == 'publish'){echo 'wpappninja_item_current';}?>"><span class="dashicons dashicons-admin-generic"></span><br/><?php _e('Configuration', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/home.php:334` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -334 +334 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div style="width: 119px;height: 79px;" onclick="document.location = '?page=<?php echo WPAPPNINJA_STATS_SLUG;?>';" class="wpappninja_item <?php if ($menu_current == 'stats'){echo 'wpappninja_item_current';}?>"><span class="dashicons dashicons-chart-area"></span><br/><?php _e('Statistics', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/home.php:336` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -336 +336 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div style="width: 119px;height: 79px;" onclick="document.location = '?page=<?php echo WPAPPNINJA_PUSH_SLUG;?>';" class="wpappninja_item <?php if ($menu_current == 'push'){echo 'wpappninja_item_current';}?>"><span class="dashicons dashicons-format-status"></span><br><?php _e('Push notifications', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/home.php:338` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -338 +338 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div style="width: 119px;height: 79px;" onclick="document.location = '?page=<?php echo WPAPPNINJA_QRCODE_SLUG;?>';" class="wpappninja_item <?php if ($menu_current == 'qrcode'){echo 'wpappninja_item_current';}?>"><span class="dashicons dashicons-camera"></span><br/><?php _e('QR Code', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/home.php:339` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -339 +339 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div style="width: 119px;height: 79px;" onclick="document.location = '?page=<?php echo WPAPPNINJA_ADSERVER_SLUG;?>';" class="wpappninja_item <?php if ($menu_current == 'adserver'){echo 'wpappninja_item_current';}?>"><span class="dashicons dashicons-megaphone"></span><br/><?php _e('Advertising', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/home.php:342` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -342 +342 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <!--<div style="width: 120px;height: 79px;position:relative" onclick="document.location = '?page=<?php echo WPAPPNINJA_PWA_SLUG;?>';" class="wpappninja_item <?php if ($menu_current == 'pwa'){echo 'wpappninja_item_current';}?>"><span class="dashicons dashicons-dashboard"></span><br/><?php _e('Progressive Web App', 'wpappninja');?></div>-->
```

### ⚪ XSS — `inc/admin/ui/home.php:345` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -345 +345 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <!--<div onclick="document.location = '?page=<?php echo WPAPPNINJA_PROMOTE_SLUG;?>';" class="wpappninja_item <?php if ($menu_current == 'promote'){echo 'wpappninja_item_current';}?>"><?php _e('Promote', 'wpappninja');?></div>-->
```

### ⚪ XSS — `inc/admin/ui/home.php:346` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/home.php
+++ b/inc/admin/ui/home.php
@@ -346 +346 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <!--<div onclick="document.location = '?page=<?php echo WPAPPNINJA_PUBLISH_SLUG;?>';" class="wpappninja_item <?php if ($menu_current == 'publish'){echo 'wpappninja_item_current';}?>"><?php _e('Publication', 'wpappninja');?></div>-->
```

### ⚪ XSS — `inc/admin/ui/options.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/options.php
+++ b/inc/admin/ui/options.php
@@ -219 +219 @@
+			// FIX: esc_html( $_GET['onlymenu'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="wpappninja_left_panel" <?php if (isset($_GET['onlymenu']) || isset($_GET['onlymenu_trad'])) {echo 'style="display:none"';} ?>>
```

### ⚪ XSS — `inc/admin/ui/options.php:280` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/options.php
+++ b/inc/admin/ui/options.php
@@ -280 +280 @@
+								// FIX: esc_html( $_GET['onlymenu_trad'] )   /* or esc_attr / wp_kses_post depending on context */
 								<?php if (isset($_GET['onlymenu_trad']) ) {echo '<script type="text/javascript">wpappninja_go_toggle = "0";jQuery(function() {wpappninja_toggle(document.getElementById(\'wpappninja_label_lang\'), \'lang\');});</script>';} ?>
```

### ⚪ XSS — `inc/admin/ui/options.php:351` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/options.php
+++ b/inc/admin/ui/options.php
@@ -351 +351 @@
+			// FIX: esc_html( $_GET['onlymenu'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="wpappninja_main_tab" <?php if (isset($_GET['onlymenu']) || isset($_GET['onlymenu_trad'])) {echo 'style="border: 0;padding: 0;width: Calc(100% - 40px);min-height:0;float:none!important;margin-top:13px;"';} ?>>
```

### ⚪ XSS — `inc/admin/ui/options.php:1846` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/options.php
+++ b/inc/admin/ui/options.php
@@ -1846 +1846 @@
+				// FIX: esc_html( $_GET['onlymenu_trad'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div style="display:<?php if (get_wpappninja_option('speed') == '0' && isset($_GET['onlymenu_trad'])) {echo 'block';}else{echo 'none';}?>">
```

### ⚪ XSS — `inc/admin/ui/submenu.php:67` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/submenu.php
+++ b/inc/admin/ui/submenu.php
@@ -67 +67 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_PUBLISH_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'publish'){echo 'wpapp_menu_admin_current';}?>"><?php _e('Name and logo', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/submenu.php:68` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/submenu.php
+++ b/inc/admin/ui/submenu.php
@@ -68 +68 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_SLUG;?>&onlymenu=true';" class="wpapp_menu_admin <?php if ($menu_current == 'settings' && isset($_GET['onlymenu'])){echo 'wpapp_menu_admin_current';}?>"><?php echo $error_message . __('Homepage and menu', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/submenu.php:69` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/submenu.php
+++ b/inc/admin/ui/submenu.php
@@ -69 +69 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_THEME_SLUG;?>&theme';" class="wpapp_menu_admin <?php if ($menu_current == 'theme' && isset($_GET['theme'])){echo 'wpapp_menu_admin_current';}?>"><?php _e('Theme', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/submenu.php:70` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/submenu.php
+++ b/inc/admin/ui/submenu.php
@@ -70 +70 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_THEME_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'theme' && !isset($_GET['theme'])){echo 'wpapp_menu_admin_current';}?>"><?php _e('Style and Javascript', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/submenu.php:71` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/submenu.php
+++ b/inc/admin/ui/submenu.php
@@ -71 +71 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_AUTO_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'auto' && !isset($_GET['settings'])){echo 'wpapp_menu_admin_current';}?>"><?php _e('Design', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/submenu.php:72` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/submenu.php
+++ b/inc/admin/ui/submenu.php
@@ -72 +72 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_SLUG;?>&onlymenu_trad=true';" class="wpapp_menu_admin <?php if ($menu_current == 'settings' && isset($_GET['onlymenu_trad'])){echo 'wpapp_menu_admin_current';}?>"><?php _e('Translate', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/submenu.php:73` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/submenu.php
+++ b/inc/admin/ui/submenu.php
@@ -73 +73 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_AUTO_SLUG;?>&settings';" class="wpapp_menu_admin <?php if ($menu_current == 'auto' && isset($_GET['settings'])){echo 'wpapp_menu_admin_current';}?>"><?php _e('Others', 'wpappninja');?></div>
```

### ⚪ XSS — `inc/admin/ui/theme.php:403` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -403 +403 @@
+				// FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
 				<h2 style="<?php if (!isset($_GET['theme']) && get_wpappninja_option('nomoreqrcode') != '0') {echo ' display:none;';} ?>background: #f5f5f5;padding: 15px;cursor: pointer;" onclick="jQuery('#wpappninja_colordesign').toggle()"><span class="dashicons dashicons-arrow-down-alt2"></span> <?php _e("Colors", "wpappninja");?></h2>
```

### ⚪ XSS — `inc/admin/ui/theme.php:404` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -404 +404 @@
+				// FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="wpappninja_div" style="<?php if (!isset($_GET['theme']) && get_wpappninja_option('nomoreqrcode') != '0') {echo ' display:none;';} ?><?php if (get_wpappninja_option('nomoretheme') != '1' && !isset($_GET['theme'])) {echo "display:none;";} ?>" id="wpappninja_colordesign">
```

### ⚪ XSS — `inc/admin/ui/theme.php:482` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -482 +482 @@
+// FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
 <h2 style="<?php if (isset($_GET['theme'])) {echo ' display:none;';} ?>background: #f5f5f5;padding: 15px;cursor: pointer;" onclick="jQuery('#wpappninja_section_<?php echo $section;?>').toggle()"><span class="dashicons dashicons-arrow-down-alt2"></span> <?php _e('On the app', 'wpappninja');?></h2>
```

### ⚪ XSS — `inc/admin/ui/theme.php:508` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -508 +508 @@
+// FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
 <h2 style="<?php if (isset($_GET['theme'])) {echo ' display:none;';} ?>background: #f5f5f5;padding: 15px;cursor: pointer;" onclick="jQuery('#wpappninja_section_<?php echo $section;?>').toggle()"><span class="dashicons dashicons-arrow-down-alt2"></span> <?php _e('On website', 'wpappninja');?></h2>
```

### ⚪ XSS — `inc/admin/ui/theme.php:551` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -551 +551 @@
+				// FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div style="float:left;margin-top: 33px;<?php if (!isset($_GET['theme'])) {echo ' display:none;';} ?>">
```

### 🔶 XSS — `inc/functions/appify.php:542` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions/seo.php:77` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions/seo.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions/seo.php:83` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions/seo.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions/seo.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions/seo.php:97` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/admin/ui/publish.php:121` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wpappninja_primary, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/admin/ui/publish.php:122` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wpappninja_secondary, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/admin/ui/pwa.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=wpappninja_pwa_home, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/admin/ui/pwa.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=wpappninja_progressive_app, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/admin/ui/stats.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=wpmobileapp_disable_stats, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/admin/ui/update.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpappninja_packagenameInt, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/functions/check.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=wpappninja_nb_downloads, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/functions/healme.php:75` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=wpappninja_bypass_notif, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `inc/functions/shortcodes.php:217` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in wpmobileapp_create_account - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `inc/functions/shortcodes.php:218` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in wpmobileapp_create_account - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `inc/admin/ui/adserver.php:310` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in _wpappninja_display_adserver_page - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `themes/wpappninja-full/functions.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/themes/wpappninja-full/functions.php
+++ b/themes/wpappninja-full/functions.php
@@ -23 +23 @@
+  // FIX: strip CR/LF and sanitize before header( $user_cache )
   setcookie( "wpappninja_cache", $user_cache, time() + 864000, COOKIEPATH, COOKIE_DOMAIN );
```

### ⚫ OPEN_REDIRECT — `wpappninja.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wpappninja.php
+++ b/wpappninja.php
@@ -152 +152 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                 wp_redirect( $url, 301 );
```

### ⚫ SSRF — `inc/api/push.php:365` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/api/push.php
+++ b/inc/api/push.php
@@ -365 +365 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_post( 'https://iid.googleapis.com/iid/v1:batchAdd', array(
```

### ⚫ XSS — `inc/admin/ui/menu.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -401 +401 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <!--<div onclick="document.location = '?page=<?php echo WPAPPNINJA_PROMOTE_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'promote'){echo 'wpapp_menu_admin_current';}?>"><?php _e('Promote', 'wpappninja');?></div>-->
```

### ⚫ XSS — `inc/admin/ui/menu.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -402 +402 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <!--<div onclick="document.location = '?page=<?php echo WPAPPNINJA_PUBLISH_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'publish'){echo 'wpapp_menu_admin_current';}?>"><?php _e('Publication', 'wpappninja');?></div>-->
```

### ⚫ XSS — `inc/admin/ui/menu.php:403` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/menu.php
+++ b/inc/admin/ui/menu.php
@@ -403 +403 @@
+// FIX: esc_html( $menu_current )   /* or esc_attr / wp_kses_post depending on context */
 <div onclick="document.location = '?page=<?php echo WPAPPNINJA_SLUG;?>';" class="wpapp_menu_admin <?php if ($menu_current == 'settings' && !isset($_GET['onlymenu'])){echo 'wpapp_menu_admin_current';}?>"><?php _e('Settings', 'wpappninja');echo $error_message;?></div>
```

### ⚫ XSS — `inc/admin/ui/theme.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/theme.php
+++ b/inc/admin/ui/theme.php
@@ -225 +225 @@
+				// FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="wpappninja_div" style="<?php if (isset($_GET['theme'])) {/*echo ' float:left;width:500px';*/} ?>">
```

### ⚫ XSS — `themes/wpappninja-full/footer.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/themes/wpappninja-full/footer.php
+++ b/themes/wpappninja-full/footer.php
@@ -83 +83 @@
+    // FIX: esc_html( $_SERVER['HTTP_X_WPAPPNINJA_ID'] )   /* or esc_attr / wp_kses_post depending on context */
     <?php /*xhr.setRequestHeader('X-WPAPPNINJA-ID', '<?php echo $_SERVER['HTTP_X_WPAPPNINJA_ID'];?>'); */ ?>
```

### ⚫ SQLI — `inc/admin/ui/adserver.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/adserver.php
+++ b/inc/admin/ui/adserver.php
@@ -63 +63 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}wpappninja_adserver SET `html` = %s, `stop` = %d, `start` = %d, `format` = %s, `logo` = %s, `title` = %s, `text` = %s, `color` = %s, `link` = %s, `lang` = %s WHERE `id` = %s", $html, $stop, $start, $format, $logo, $title, $text, $color, $link, $lang, $updateID));
```

### ⚫ SQLI — `inc/admin/ui/adserver.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/adserver.php
+++ b/inc/admin/ui/adserver.php
@@ -65 +65 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->prefix}wpappninja_adserver (`html`, `stop`, `start`, `format`, `logo`, `title`, `text`, `color`, `link`, `lang`) VALUES (%s, %d, %d, %s, %s, %s, %s, %s, %s, %s)", $html, $stop, $start, $format, $logo, $title, $text, $color, $link, $lang));
```

### ⚫ SQLI — `inc/admin/ui/adserver.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/adserver.php
+++ b/inc/admin/ui/adserver.php
@@ -262 +262 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $editad )   /* never interpolate raw */
 						$editad 		= $wpdb->get_row($wpdb->prepare("SELECT `html`, `stop`, `start`, `format`, `logo`, `title`, `text`, `color`, `link`, `lang` FROM {$wpdb->prefix}wpappninja_adserver WHERE `id` = %d", $adID));
```

### ⚫ SQLI — `inc/admin/ui/push.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -101 +101 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}wpappninja_push SET `id_post` = %s, `titre` = %s, `message` = %s, `image` = %s, `send_date` = %s, `lang` = %s, `category` = %s WHERE `id` = %s", $id_post, $title, $content, $image, $timestamp, $lang, $customcat, $updateID));
```

### ⚫ SQLI — `inc/admin/ui/push.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -106 +106 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 							$wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->prefix}wpappninja_push (`id_post`, `titre`, `message`, `image`, `send_date`, `lang`, `category`) VALUES (%s, %s, %s, %s, %s, %s, %s)", $id_post, $title, $content, $image, $timestamp, $code, $customcat));
```

### ⚫ SQLI — `inc/admin/ui/push.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -109 +109 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->prefix}wpappninja_push (`id_post`, `titre`, `message`, `image`, `send_date`, `lang`, `category`) VALUES (%s, %s, %s, %s, %s, %s, %s)", $id_post, $title, $content, $image, $timestamp, $lang, $customcat));
```

### ⚫ SQLI — `inc/admin/ui/push.php:469` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/ui/push.php
+++ b/inc/admin/ui/push.php
@@ -469 +469 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $query )   /* never interpolate raw */
 				$query = $wpdb->get_results($wpdb->prepare("SELECT `id`, `id_post`, `titre`, `message`, `image`, `send_date`, `sended`, `log`, `lang`, `category` FROM {$wpdb->prefix}wpappninja_push WHERE `sended` != %s GROUP BY send_date ORDER BY `send_date` DESC LIMIT %d,%d", '2', $limit, $number));
```

### ⚫ XSS — `inc/api/json.php:1169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/json.php
+++ b/inc/api/json.php
@@ -1169 +1169 @@
+		// FIX: esc_html( $_GET['c'] )   /* or esc_attr / wp_kses_post depending on context */
 		body input.button {background-color: #<?php echo substr(sanitize_text_field($_GET['c']), 0, 6);?> !important;box-shadow: 0 0px 0 #000 !important;}
```

### ⚫ SQLI — `inc/api/push.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/push.php
+++ b/inc/api/push.php
@@ -310 +310 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $user_bdd_id )   /* never interpolate raw */
 		$user_bdd_id = $wpdb->get_row($wpdb->prepare("SELECT `id` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `user_id` = %s", $user_id));
```

### ⚫ SQLI — `inc/api/push.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/push.php
+++ b/inc/api/push.php
@@ -313 +313 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->prefix}wpappninja_push_perso (`user_id`) VALUES (%s)", $user_id));
```

### ⚫ SQLI — `inc/api/push.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/push.php
+++ b/inc/api/push.php
@@ -350 +350 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $registered )   /* never interpolate raw */
 		$registered = $wpdb->get_results($wpdb->prepare("SELECT `device_id` FROM {$wpdb->prefix}wpappninja_ids WHERE `device_id` = %s", $device));
```

### ⚫ SQLI — `inc/api/push.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/push.php
+++ b/inc/api/push.php
@@ -353 +353 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}wpappninja_ids SET `registration_id` = %s, `lang` = %s WHERE `device_id` = %s", $id, $lang, $device));
```

### ⚫ SQLI — `inc/api/push.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/push.php
+++ b/inc/api/push.php
@@ -355 +355 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->prefix}wpappninja_ids (`registration_id`, `device_id`, `lang`) VALUES (%s, %s, %s)", $id, $device, $lang));
```

### ⚫ SQLI — `inc/api/read_enhanced.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/read_enhanced.php
+++ b/inc/api/read_enhanced.php
@@ -150 +150 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_bdd_id_check )   /* never interpolate raw */
 	$user_bdd_id_check = $wpdb->get_row($wpdb->prepare("SELECT `user_id` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $_COOKIE['HTTP_X_WPAPPNINJA_ID']));
```

### ⚫ SQLI — `inc/api/read_enhanced.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/read_enhanced.php
+++ b/inc/api/read_enhanced.php
@@ -171 +171 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}wpappninja_push_perso SET `category` = %s WHERE `id` = %s", $user_category, $user_id));
```

### ⚫ SQLI — `inc/api/read_enhanced.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/read_enhanced.php
+++ b/inc/api/read_enhanced.php
@@ -176 +176 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_settings )   /* never interpolate raw */
 	$user_settings = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $user_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -233 +233 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $user_bdd_id )   /* never interpolate raw */
 		$user_bdd_id = $wpdb->get_row($wpdb->prepare("SELECT `id`, `user_id` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $cookie_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -246 +246 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $user_bdd_id )   /* never interpolate raw */
 		$user_bdd_id = $wpdb->get_row($wpdb->prepare("SELECT `id` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `user_id` = %s", $user_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -249 +249 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->prefix}wpappninja_push_perso (`user_id`) VALUES (%s)", $user_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -265 +265 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $user_bdd_id )   /* never interpolate raw */
 		$user_bdd_id = $wpdb->get_row($wpdb->prepare("SELECT `id` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `user_id` = %s", $user_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -268 +268 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->prefix}wpappninja_push_perso (`user_id`) VALUES (%s)", $user_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:287` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -287 +287 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wma_bdd_id )   /* never interpolate raw */
 			$wma_bdd_id = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $wma_user_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -304 +304 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}wpappninja_push_perso SET category = %s WHERE `id` = %s", $cat_i, $wma_user_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -310 +310 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wma_bdd_id )   /* never interpolate raw */
             $wma_bdd_id = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $wma_user_id));
```

### ⚫ SQLI — `inc/common/deeplinking.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/common/deeplinking.php
+++ b/inc/common/deeplinking.php
@@ -323 +323 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}wpappninja_push_perso SET category = %s WHERE `id` = %s", $cat_i, $wma_user_id));
```

### ⚫ SQLI — `inc/functions/format.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/format.php
+++ b/inc/functions/format.php
@@ -313 +313 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $query )   /* never interpolate raw */
         $query = $wpdb->get_results($wpdb->prepare("SELECT `message`, `id_post`, titre, image FROM {$wpdb->prefix}wpappninja_push WHERE `sended` = %s AND id = %s LIMIT 1", '1', $id));
```

### ⚫ SQLI — `inc/functions/sdk2019.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/sdk2019.php
+++ b/inc/functions/sdk2019.php
@@ -228 +228 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_settings )   /* never interpolate raw */
 	$user_settings = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $user_id));
```

### ⚫ SQLI — `inc/functions/shortcodes.php:630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -630 +630 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_bdd_id_check )   /* never interpolate raw */
 	$user_bdd_id_check = $wpdb->get_row($wpdb->prepare("SELECT device_id FROM {$wpdb->prefix}wpappninja_ids as a JOIN {$wpdb->prefix}wpappninja_push_perso as b ON a.device_id = b.user_id WHERE b.id = %s", $cookieid));
```

### ⚫ SQLI — `inc/functions/shortcodes.php:644` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -644 +644 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}wpappninja_push_perso SET `category` = %s WHERE `id` = %s", $user_category, $user_id));
```

### ⚫ SQLI — `inc/functions/shortcodes.php:649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -649 +649 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_settings )   /* never interpolate raw */
 	$user_settings = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $user_id));
```

### ⚫ SQLI — `inc/functions/shortcodes.php:1002` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -1002 +1002 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_settings )   /* never interpolate raw */
 	$user_settings = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $user_id));
```

### ⚫ SQLI — `inc/functions/shortcodes.php:1242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -1242 +1242 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->prefix}wpappninja_home_perso (category,id) VALUES (%s,%s) ON DUPLICATE KEY UPDATE category = %s", $user_category, $user_id, $user_category));
```

### ⚫ SQLI — `inc/functions/shortcodes.php:1248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -1248 +1248 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_settings )   /* never interpolate raw */
 	$user_settings = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_home_perso WHERE `id` = %s", $user_id));
```

### ⚫ SQLI — `inc/functions/shortcodes.php:1354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -1354 +1354 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_settings )   /* never interpolate raw */
 	$user_settings = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_home_perso WHERE `id` = %s", $user_id));
```

### ⚫ SQLI — `inc/functions/shortcodes.php:1609` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/shortcodes.php
+++ b/inc/functions/shortcodes.php
@@ -1609 +1609 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $user_settings )   /* never interpolate raw */
 	$user_settings = $wpdb->get_row($wpdb->prepare("SELECT `category` FROM {$wpdb->prefix}wpappninja_push_perso WHERE `id` = %s", $user_id));
```

### ⚫ SQLI — `inc/stats/boot.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/stats/boot.php
+++ b/inc/stats/boot.php
@@ -91 +91 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->prefix}wpappninja_stats (`user_id`, `action`, `value`, `nb`, `date`) VALUES (%s, %s, %s, %d, %s)", $id, $action, $value, $nb, current_time('timestamp')));
```

### ⚫ SQLI — `inc/stats/boot.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/stats/boot.php
+++ b/inc/stats/boot.php
@@ -108 +108 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $u )   /* never interpolate raw */
 	$u = $wpdb->get_results($wpdb->prepare("SELECT id FROM {$wpdb->prefix}wpappninja_stats_users WHERE `id` = %s", $id));
```

### ⚫ SQLI — `inc/stats/boot.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/stats/boot.php
+++ b/inc/stats/boot.php
@@ -115 +115 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->prefix}wpappninja_stats_users (`id`, `platform`, `lang`) VALUES (%s, %s, %s)", $id, 'android', ''));
```

### ⚫ SQLI — `inc/stats/boot.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/stats/boot.php
+++ b/inc/stats/boot.php
@@ -118 +118 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->prefix}wpappninja_stats_users (`id`, `platform`, `lang`) VALUES (%s, %s, %s)", $id, 'ios', ''));
```

### ⚫ SQLI — `inc/stats/boot.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/stats/boot.php
+++ b/inc/stats/boot.php
@@ -131 +131 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->prefix}wpappninja_stats_users (`id`, `continent`, `country`, `city`, `platform`, `lang`) VALUES (%s, %s, %s, %s, %s, %s)", $id, "", "", "", $platform, wpappninja_get_lang()));
```

### ⚫ XSS — `themes/wpappninja-full/404.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/wpappninja-full/404.php
+++ b/themes/wpappninja-full/404.php
@@ -61 +61 @@
+		// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div data-instant>' . do_shortcode('[' . esc_html($shortcode) . ']') . '</div>';
```

### ⚫ XSS — `themes/wpappninja-full/index.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/wpappninja-full/index.php
+++ b/themes/wpappninja-full/index.php
@@ -51 +51 @@
+			// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div data-instant>' . do_shortcode('[' . esc_html($shortcode) . ']') . '</div>';
```

### ⚫ XSS — `themes/wpappninja-full/page.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/wpappninja-full/page.php
+++ b/themes/wpappninja-full/page.php
@@ -38 +38 @@
+			// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div data-instant>' . do_shortcode('[' . esc_html($shortcode) . ']') . '</div>';
```

### ⚫ XSS — `themes/wpappninja-full/singular.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/wpappninja-full/singular.php
+++ b/themes/wpappninja-full/singular.php
@@ -38 +38 @@
+			// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div data-instant>' . do_shortcode('[' . esc_html($shortcode) . ']') . '</div>';
```

---

```
======================================
Round Summary

Target:          wpappninja
Version:         11.80
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      107  FalsePositives(x-verified): 52
Root Cause:      box-shadow: 0 0 2px #eee;" src="https://wpmobile.app/?rand=<?php echo uniqid();?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
