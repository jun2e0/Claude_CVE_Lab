# Vulnerability Scan Report — `yellow-pencil-visual-theme-customizer` v7.6.7

- Generated: 2026-08-12 01:40:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60f1ef69978e44c38dae22eb55511a67929636d64d340e227a93ec0810625040`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 25 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/settings.php:88` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -88 +88 @@
+			// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo admin_url('admin.php?page=wyp-welcome-screen'); ?>" class="nav-tab<?php if(!isset($_GET['tab'])){ ?> nav-tab-active<?php } ?>">Hello</a>
```

### 🟠 XSS — `admin/settings.php:89` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -89 +89 @@
+			// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo admin_url('admin.php?page=wyp-welcome-screen&tab=resources'); ?>" class="nav-tab<?php if(isset($_GET['tab'])){ ?> nav-tab-active<?php } ?>">Resources</a>
```

### 🟠 XSS — `admin/settings.php:288` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -288 +288 @@
+	// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="wyp-inline-editor-<?php echo $key; ?>" class='wyp-inline-css'><?php echo stripslashes($data); ?></div>
```

### 🟢 FILE_DELETE — `yellow-pencil.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -232 +232 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($file_array['tmp_name']);
```

### 🟢 FILE_DELETE — `yellow-pencil.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -242 +242 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($file_array['tmp_name']);
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -182 +182 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         if (!update_option("yp_anim_" . $name, $css)) {
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:183` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -183 +183 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             add_option("yp_anim_" . $name, $css);
```

### 🔵 XSS — `yellow-pencil.php:247` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -247 +247 @@
+        // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
         die(wp_get_attachment_url($id));
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:269` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -269 +269 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         if (!update_option("yp_op_" . $name, $value)) {
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:270` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -270 +270 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             add_option("yp_op_" . $name, $value);
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:346` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -346 +346 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             if (!update_option("yp_selector_comments", $value)) {
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:347` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -347 +347 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 add_option("yp_selector_comments", $value);
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:417` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -417 +417 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             delete_option('wt_'.$value.'_css');
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:418` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -418 +418 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             delete_option('wt_'.$value.'_styles');
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:447` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -447 +447 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             delete_option(trim(wp_strip_all_tags(($_POST['wyp_delete_animate']))));
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:453` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -453 +453 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             delete_option('wt_'.$reset_type.'_css');
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:454` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -454 +454 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             delete_option('wt_'.$reset_type.'_styles');
```

### 🔵 XSS — `yellow-pencil.php:1426` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -1426 +1426 @@
+        // FIX: esc_html( $page_id )   /* or esc_attr / wp_kses_post depending on context */
         echo "<script id='wyp_page_details'>".$page_id."|".$page_type."|".$edit_mode."</script>";
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2042` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2042 +2042 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         if (!update_option('yp_live_view_css_data', $css)) {
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2043` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2043 +2043 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             add_option('yp_live_view_css_data', $css);
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2161` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2161 +2161 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 if (!update_option('wt_css', $css)) {
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2162 +2162 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option('wt_css', $css);
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2170` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2170 +2170 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 if (!update_option('wt_styles', $styles)) {
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2171` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2171 +2171 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option('wt_styles', $styles);
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2203` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2203 +2203 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 if (!update_option('wt_' . $type . '_css', $css)) {
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2204 +2204 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option('wt_' . $type . '_css', $css);
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2207 +2207 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 delete_option('wt_' . $type . '_css');
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2212` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2212 +2212 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 if (!update_option('wt_' . $type . '_styles', $styles)) {
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2213` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2213 +2213 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option('wt_' . $type . '_styles', $styles);
```

### 🔵 OPTIONS_WRITE — `yellow-pencil.php:2216` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -2216 +2216 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 delete_option('wt_' . $type . '_styles');
```

### ⚪ XSS — `yellow-pencil.php:1503` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -1503 +1503 @@
+            // FIX: esc_html( $css )   /* or esc_attr / wp_kses_post depending on context */
             echo $css;
```

### ⚪ OPTIONS_WRITE — `yellow-pencil.php:3700` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -3700 +3700 @@
+                  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                   if (!update_option($key, $value)) {
```

### ⚪ OPTIONS_WRITE — `yellow-pencil.php:3701` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -3701 +3701 @@
+                      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                       add_option($key, $value);
```

## Cross-verified false positives

### ⚫ SSRF — `admin/lib/subscription-cancellation.php:451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/lib/subscription-cancellation.php
+++ b/admin/lib/subscription-cancellation.php
@@ -451 +451 @@
+// FIX: wp_http_validate_url( $raw_response ) + host allowlist before the request
 $raw_response = wp_remote_post('https://waspthemes.com/yellow-pencil/feedback/', array(
```

### ⚫ XSS — `admin/settings.php:523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -523 +523 @@
+				        // FIX: esc_html( $_POST["wyp-customizations"] )   /* or esc_attr / wp_kses_post depending on context */
 				        <p><strong><?php echo count($_POST["wyp-customizations"]); ?> customization deleted.</strong></p>
```

### ⚫ XSS — `admin/settings.php:548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -548 +548 @@
+				        // FIX: esc_html( $_POST["wyp-animations"] )   /* or esc_attr / wp_kses_post depending on context */
 				        <p><strong><?php echo count($_POST["wyp-animations"]); ?> animation deleted.</strong></p>
```

### ⚫ XSS — `editor/editor.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/editor/editor.php
+++ b/editor/editor.php
@@ -160 +160 @@
+	// FIX: esc_html( $_GET['href'] )   /* or esc_attr / wp_kses_post depending on context */
 	<iframe data-page-href="<?php echo wyp_urlencode(esc_url($_GET['href'])); ?>" data-page-id="<?php echo esc_attr($_GET['wyp_page_id']); ?>" data-page-type="<?php echo esc_attr($_GET['wyp_page_type']); ?>" data-page-visitor="<?php echo isset($_GET['wyp_out']); ?>" id="wyp-customizing-type-frame" style="border-width: 0px;display:none;position:fixed;width:100%;height:100%;top:0;left:0;z-index:2147483645;" data-src="<?php echo esc_attr($customize_type_link); ?>" tabindex="-1"></iframe>
```

### ⚫ FILE_UPLOAD — `yellow-pencil.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches download_url, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -216 +216 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $tmp = download_url($url, 60);
```

### ⚫ FILE_UPLOAD — `yellow-pencil.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches media_handle_sideload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -238 +238 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $id = media_handle_sideload($file_array, 0, $_POST["wyp_id"]);
```

### ⚫ SQLI — `yellow-pencil.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/yellow-pencil.php
+++ b/yellow-pencil.php
@@ -205 +205 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $attachments )   /* never interpolate raw */
         $attachments = $wpdb->get_results( "SELECT * FROM $wpdb->posts WHERE post_title = '".esc_sql($_POST["wyp_id"])."' AND post_type = 'attachment' ", OBJECT);
```

---

```
======================================
Round Summary

Target:          yellow-pencil-visual-theme-customizer
Version:         7.6.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      33  FalsePositives(x-verified): 7
Root Cause:      <a href="<?php echo admin_url('admin.php?page=wyp-welcome-screen'); ?>" class="n
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
