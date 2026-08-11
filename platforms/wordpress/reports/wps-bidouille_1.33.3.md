# Vulnerability Scan Report — `wps-bidouille` v1.33.3

- Generated: 2026-08-11 01:18:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b964b67346f8ce9a31fcd80ef5b34e55a940bc378d8137d4af17a2d46a8008f9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 8 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `blocks/check_cache.php:41` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/blocks/check_cache.php
+++ b/blocks/check_cache.php
@@ -41 +41 @@
+			// FIX: esc_html( $scan_cache )   /* or esc_attr / wp_kses_post depending on context */
 			<?php echo $scan_cache; ?>
```

### 🟢 OPTIONS_WRITE — `classes/removefromcache.php:294` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/removefromcache.php
+++ b/classes/removefromcache.php
@@ -294 +294 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'list_post_without_cache', $data );
```

### 🟢 OPTIONS_WRITE — `classes/removefromcache.php:326` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/removefromcache.php
+++ b/classes/removefromcache.php
@@ -326 +326 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'list_post_without_cache', $data );
```

### 🟢 OPTIONS_WRITE — `classes/removefromcache.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/removefromcache.php
+++ b/classes/removefromcache.php
@@ -358 +358 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'list_post_without_cache', $data );
```

### 🟢 OPTIONS_WRITE — `classes/removefromcache.php:475` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/removefromcache.php
+++ b/classes/removefromcache.php
@@ -475 +475 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'list_post_without_cache', array_diff( $list_post_without_cache, array( $post_id ) ) );
```

### 🟢 OPTIONS_WRITE — `classes/removefromcache.php:482` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/removefromcache.php
+++ b/classes/removefromcache.php
@@ -482 +482 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'list_post_without_cache', $list_post_without_cache );
```

### 🔵 XSS — `blocks/menu.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -39 +39 @@
+            // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
             <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-bidouille-suggest-plugins' ) ? 'current' : ''; ?>">
```

### 🔵 OPTIONS_WRITE — `classes/plugin.php:343` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/plugin.php
+++ b/classes/plugin.php
@@ -343 +343 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'wps_notifs_ajax', (int) $count );
```

### 🔵 OPTIONS_WRITE — `classes/plugin.php:365` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/plugin.php
+++ b/classes/plugin.php
@@ -365 +365 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'wps_notifs_ajax', (int) $_POST['number'] );
```

### ⚪ XSS — `admin_page/suggest_plugins_themes.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin_page/suggest_plugins_themes.php
+++ b/admin_page/suggest_plugins_themes.php
@@ -19 +19 @@
+        // FIX: esc_html( $_GET['act'] )   /* or esc_attr / wp_kses_post depending on context */
         <a class="<?php echo ( ( isset( $_GET['act'] ) && ( 'plugins' === $_GET['act'] ) ) || ! isset( $_GET['act'] ) ) ? 'current' : ''; ?>" href="<?php echo admin_url( 'admin.php?page=wps-bidouille-suggest-plugins&tab=wps_bidouille&act=plugins' ); ?>"><i class="fas fa-plug" data-fa-transform="rotate-45"></i> <?php _e( 'Plugins' ); ?></a>
```

### ⚪ XSS — `admin_page/suggest_plugins_themes.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin_page/suggest_plugins_themes.php
+++ b/admin_page/suggest_plugins_themes.php
@@ -20 +20 @@
+        // FIX: esc_html( $_GET['act'] )   /* or esc_attr / wp_kses_post depending on context */
         <a class="<?php echo ( ( isset( $_GET['act'] ) && ( 'themes' === $_GET['act'] ) ) ) ? 'current' : ''; ?>" href="<?php echo admin_url( 'admin.php?page=wps-bidouille-suggest-plugins&tab=wps_bidouille&act=themes' ); ?>"><i class="fas fa-pencil-alt"></i> <?php _e( 'Themes' ); ?></a>
```

### ⚪ XSS — `admin_page/suggest_plugins_themes.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin_page/suggest_plugins_themes.php
+++ b/admin_page/suggest_plugins_themes.php
@@ -21 +21 @@
+        // FIX: esc_html( $_GET['act'] )   /* or esc_attr / wp_kses_post depending on context */
         <a class="premium <?php echo ( isset( $_GET['act'] ) && 'plugins_premium' === $_GET['act'] ) ? 'current' : ''; ?>" href="<?php echo admin_url( 'admin.php?page=wps-bidouille-suggest-plugins&tab=wps_bidouille&act=plugins_premium' ); ?>"><i class="fas fa-star"></i> <?php _e( 'Plugins' ); ?> premium</a>
```

### ⚪ XSS — `admin_page/suggest_plugins_themes.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin_page/suggest_plugins_themes.php
+++ b/admin_page/suggest_plugins_themes.php
@@ -22 +22 @@
+        // FIX: esc_html( $_GET['act'] )   /* or esc_attr / wp_kses_post depending on context */
         <a class="premium <?php echo ( isset( $_GET['act'] ) && 'themes_premium' === $_GET['act'] ) ? 'current' : ''; ?>" href="<?php echo admin_url( 'admin.php?page=wps-bidouille-suggest-plugins&tab=wps_bidouille&act=themes_premium' ); ?>"><i class="fas fa-star"></i> <?php _e( 'Themes' ); ?> premium</a>
```

### ⚪ XSS — `blocks/menu.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -9 +9 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-bidouille' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:18` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -18 +18 @@
+            // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
             <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-bidouille-remove-from-cache' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:27` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -27 +27 @@
+            // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
             <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-bidouille-white-label' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -33 +33 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-bidouille-tools' ) ? 'current' : ''; ?>">
```

### 🔶 PHP_OBJECT_INJECTION — `classes/helpers.php:946` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wps_certificate_ssl, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/plugin.php:355` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/plugin.php:564` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wps_api_plugin_information_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/removefromcache.php:294` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=list_post_without_cache, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/removefromcache.php:326` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=list_post_without_cache, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/removefromcache.php:358` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=list_post_without_cache, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/removefromcache.php:392` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=list_post_without_cache, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/tools.php:621` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wps_save_settings, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `blocks/check_cache.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/check_cache.php
+++ b/blocks/check_cache.php
@@ -32 +32 @@
+                       // FIX: esc_html( $_POST['scan_cache_url'] )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo( isset( $_POST['scan_cache_url'] ) ? esc_attr( $_POST['scan_cache_url'] ) : '' ); ?>"
```

### ⚫ XSS — `blocks/check_cache.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/check_cache.php
+++ b/blocks/check_cache.php
@@ -40 +40 @@
+            // FIX: esc_html( $_POST['scan_cache_url'] )   /* or esc_attr / wp_kses_post depending on context */
             <p><?php echo __( 'Result of the page', 'wps-bidouille' ) . ' : ' . ( isset( $_POST['scan_cache_url'] ) && ! empty( $_POST['scan_cache_url'] ) ? esc_url( $_POST['scan_cache_url'] ) : get_site_url() ); ?></p>
```

---

```
======================================
Round Summary

Target:          wps-bidouille
Version:         1.33.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      25  FalsePositives(x-verified): 2
Root Cause:      <?php echo $scan_cache; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
