# Vulnerability Scan Report — `newsletter` v9.3.7

- Generated: 2026-09-13 02:50:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f892ce7b95e0f21d2e1b99d19978c1d832e1456893722c2b6ea2f802cc04f64`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🔶 axis_review | 11 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 25 |
| ⚫ likely_false_positive | 36 |

> Knowledge base has 75 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `emails/emails.php:211` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/emails/emails.php
+++ b/emails/emails.php
@@ -211 +211 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('newsletter_view_message', $message);
```

### 🟠 LFI — `emails/emails.php:283` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/emails/emails.php
+++ b/emails/emails.php
@@ -283 +283 @@
+// FIX: use an allowlist; validate_file($theme['dir']) and restrict to a known base dir
 include $theme['dir'] . '/theme.php';
```

### 🟠 XSS — `subscription/page.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/subscription/page.php
+++ b/subscription/page.php
@@ -83 +83 @@
+            // FIX: esc_html( $alert )   /* or esc_attr / wp_kses_post depending on context */
             alert("<?php echo addslashes(strip_tags($alert)); ?>");
```

### 🟠 XSS — `system/status.php:396` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/system/status.php
+++ b/system/status.php
@@ -396 +396 @@
+                                    // FIX: esc_html( $ip )   /* or esc_attr / wp_kses_post depending on context */
                                     IP: <?php echo $ip ?><br>
```

### 🟡 LFI — `emails/new.php:31` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/emails/new.php
+++ b/emails/new.php
@@ -31 +31 @@
+// FIX: use an allowlist; validate_file($theme['dir']) and restrict to a known base dir
 include $theme['dir'] . '/theme.php';
```

### 🟡 LFI — `emails/new.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/emails/new.php
+++ b/emails/new.php
@@ -40 +40 @@
+// FIX: use an allowlist; validate_file($theme['dir']) and restrict to a known base dir
 include $theme['dir'] . '/theme-text.php';
```

### 🟡 LFI — `emails/new.php:74` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/emails/new.php
+++ b/emails/new.php
@@ -74 +74 @@
+// FIX: use an allowlist; validate_file($theme['dir']) and restrict to a known base dir
 include $theme['dir'] . '/theme.php';
```

### 🟡 LFI — `emails/new.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/emails/new.php
+++ b/emails/new.php
@@ -83 +83 @@
+// FIX: use an allowlist; validate_file($theme['dir']) and restrict to a known base dir
 include $theme['dir'] . '/theme-text.php';
```

### 🟡 LFI — `emails/new.php:145` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/emails/new.php
+++ b/emails/new.php
@@ -145 +145 @@
+// FIX: use an allowlist; validate_file($theme['dir']) and restrict to a known base dir
 <?php @include $theme['dir'] . '/theme-options.php'; ?>
```

### 🟡 XSS — `includes/controls.php:2040` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/controls.php
+++ b/includes/controls.php
@@ -2040 +2040 @@
+// FIX: esc_html( $config )   /* or esc_attr / wp_kses_post depending on context */
 echo 'tnp_controls_init(' . wp_json_encode($config), ');' . PHP_EOL;
```

### 🟢 LFI — `emails/emails.php:326` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/emails/emails.php
+++ b/emails/emails.php
@@ -326 +326 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = include $theme['dir'] . '/theme-text.php';
```

### 🟢 LFI — `emails/emails.php:373` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/emails/emails.php
+++ b/emails/emails.php
@@ -373 +373 @@
+// FIX: use an allowlist; validate_file($theme['dir']) and restrict to a known base dir
 include $theme['dir'] . '/theme.php';
```

### 🟢 LFI — `emails/emails.php:382` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/emails/emails.php
+++ b/emails/emails.php
@@ -382 +382 @@
+// FIX: use an allowlist; validate_file($theme['dir']) and restrict to a known base dir
 include $theme['dir'] . '/theme-text.php';
```

### ⚪ XSS — `emails/nav.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/emails/nav.php
+++ b/emails/nav.php
@@ -11 +11 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_statistics_index' ? 'active' : '' ?>">
```

### ⚪ XSS — `main/automatednav.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/automatednav.php
+++ b/main/automatednav.php
@@ -10 +10 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === ''?'active':''?>"><a href="?page=newsletter_main_automatedindex">&laquo;</a></li>
```

### ⚪ XSS — `main/automatednav.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/automatednav.php
+++ b/main/automatednav.php
@@ -11 +11 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_automatededit'?'active':''?>"><a href="?page=newsletter_main_automatededit"><?php _e('Settings', 'newsletter')?></a></li>
```

### ⚪ XSS — `main/automatednav.php:12` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/automatednav.php
+++ b/main/automatednav.php
@@ -12 +12 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_automatedtemplate'?'active':''?>"><a href="?page=newsletter_main_automatedtemplate"><?php _e('Template', 'newsletter')?></a></li>
```

### ⚪ XSS — `main/automatednav.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/automatednav.php
+++ b/main/automatednav.php
@@ -13 +13 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_automatednewsletters'?'active':''?>"><a href="?page=newsletter_main_automatednewsletters"><?php _e('Newsletters', 'newsletter')?></a></li>
```

### ⚪ XSS — `main/autorespondernav.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/autorespondernav.php
+++ b/main/autorespondernav.php
@@ -16 +16 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === ''?'active':''?>"><a href="?page=newsletter_main_autoresponderindex">&laquo;</a></li>
```

### ⚪ XSS — `main/autorespondernav.php:17` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/autorespondernav.php
+++ b/main/autorespondernav.php
@@ -17 +17 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_autoresponderedit'?'active':''?>"><a href="?page=newsletter_main_autoresponderedit"><?php _e('Settings', 'newsletter')?></a></li>
```

### ⚪ XSS — `main/autorespondernav.php:18` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/autorespondernav.php
+++ b/main/autorespondernav.php
@@ -18 +18 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_autorespondermessages'?'active':''?>"><a href="?page=newsletter_main_autorespondermessages"><?php _e('Emails', 'newsletter')?></a></li>
```

### ⚪ XSS — `main/autorespondernav.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/autorespondernav.php
+++ b/main/autorespondernav.php
@@ -20 +20 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_autoresponderusers'?'active':''?>"><a href="?page=newsletter_main_autoresponderusers"><?php _e('Subscribers', 'newsletter')?></a></li>
```

### ⚪ XSS — `main/autorespondernav.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main/autorespondernav.php
+++ b/main/autorespondernav.php
@@ -22 +22 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_autoresponderstatistics'?'active':''?>"><a href="?page=newsletter_main_autoresponderstatistics"><?php _e('Statistics', 'newsletter')?></a></li>
```

### ⚪ XSS — `subscription/nav.php:6` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -6 +6 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <!--<li class="<?php echo $p === 'newsletter_subscription_index'?'active':''?>"><a href="?page=newsletter_subscription_index">Overview</a></li>-->
```

### ⚪ XSS — `subscription/nav.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -7 +7 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_subscription_form'?'active':''?>"><a href="?page=newsletter_subscription_form">Form</a></li>
```

### ⚪ XSS — `subscription/nav.php:8` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -8 +8 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <!--<li class="<?php echo $p === 'newsletter_subscription_sources'?'active':''?>"><a href="?page=newsletter_subscription_sources">Forms</a></li>-->
```

### ⚪ XSS — `subscription/nav.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -9 +9 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_subscription_options'?'active':''?>"><a href="?page=newsletter_subscription_options">Settings</a></li>
```

### ⚪ XSS — `subscription/nav.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -10 +10 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_subscription_confirmation'?'active':''?>"><a href="?page=newsletter_subscription_confirmation">Confirmation</a></li>
```

### ⚪ XSS — `subscription/nav.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -11 +11 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_subscription_welcome'?'active':''?>"><a href="?page=newsletter_subscription_welcome">Welcome</a></li>
```

### ⚪ XSS — `subscription/nav.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -13 +13 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_autoresponder_subscription_index'?'active':''?>"><a href="?page=newsletter_autoresponder_subscription_index">Welcome series</a></li>
```

### ⚪ XSS — `subscription/nav.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -15 +15 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_subscription_autoresponder'?'active':''?>"><a href="?page=newsletter_subscription_autoresponder">Welcome series</a></li>
```

### ⚪ XSS — `subscription/nav.php:17` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -17 +17 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_subscription_antispam'?'active':''?>"><a href="?page=newsletter_subscription_antispam">Antispam</a></li>
```

### ⚪ XSS — `subscription/nav.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/nav.php
+++ b/subscription/nav.php
@@ -19 +19 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_subscription_debug'?'active':''?>"><a href="?page=newsletter_subscription_debug">Debug</a></li>
```

### ⚪ XSS — `system/nav.php:6` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/system/nav.php
+++ b/system/nav.php
@@ -6 +6 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_system_status' ? 'active' : '' ?>">
```

### ⚪ XSS — `system/nav.php:12` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/system/nav.php
+++ b/system/nav.php
@@ -12 +12 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_system_delivery' ? 'active' : '' ?>"><a href="?page=newsletter_system_delivery">Sending</a></li>
```

### ⚪ XSS — `system/nav.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/system/nav.php
+++ b/system/nav.php
@@ -13 +13 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_system_scheduler' ? 'active' : '' ?>">
```

### ⚪ XSS — `system/nav.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/system/nav.php
+++ b/system/nav.php
@@ -19 +19 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_system_logs' ? 'active' : '' ?>"><a href="?page=newsletter_system_logs">Logs</a></li>
```

### ⚪ XSS — `system/nav.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/system/nav.php
+++ b/system/nav.php
@@ -21 +21 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li class="<?php echo $_GET['page'] === 'newsletter_system_backup' ? 'active' : '' ?>"><a href="?page=newsletter_system_backup">Settings backup</a></li>
```

### 🔶 SQL_INJECTION — `emails/emails.php:150` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $email reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/module-admin.php:385` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $user_count reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/module.php:492` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $user_count reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `plugin.php:396` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=css)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `emails/index.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:emails\index.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `emails/presets.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:emails\presets.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/module-admin.php:386` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=newsletter_user_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/module.php:493` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=newsletter_user_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/module.php:161` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `profile/profile.php:709` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=newsletter_user_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `statistics/statistics.php:208` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler tracking is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_tnptr,wp_ajax_tnptr and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `composer/composer-admin.php:246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('composer'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/composer/composer-admin.php
+++ b/composer/composer-admin.php
@@ -246 +246 @@
+// FIX: use an allowlist; validate_file($defaults_file) and restrict to a known base dir
 include $defaults_file;
```

### ⚫ LFI — `composer/composer-admin.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('composer'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/composer/composer-admin.php
+++ b/composer/composer-admin.php
@@ -278 +278 @@
+// FIX: use an allowlist; validate_file($block['dir']) and restrict to a known base dir
 include $block['dir'] . '/options.php';
```

### ⚫ XSS — `statistics/index-nav.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/statistics/index-nav.php
+++ b/statistics/index-nav.php
@@ -9 +9 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_reports_indexurls'?'active':''?>"><a href="?page=newsletter_reports_indexurls"><?php _e('Links', 'newsletter')?></a></li>
```

### ⚫ XSS — `emails/edit-nav.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/edit-nav.php
+++ b/emails/edit-nav.php
@@ -16 +16 @@
+        // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
         <li class="<?php echo $p === 'newsletter_emails_composer' ? 'active' : '' ?>"><a href="<?php echo $edit_url; ?>"><?php esc_html_e('Edit', 'newsletter') ?></a></li>
```

### ⚫ XSS — `emails/edit-nav.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/edit-nav.php
+++ b/emails/edit-nav.php
@@ -18 +18 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_emails_edit' ? 'active' : '' ?>"><a href="?page=newsletter_emails_edit&id=<?php echo $id; ?>"><?php esc_html_e('Sending', 'newsletter') ?></a></li>
```

### ⚫ XSS — `emails/edit-nav.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/edit-nav.php
+++ b/emails/edit-nav.php
@@ -19 +19 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_emails_logs' ? 'active' : '' ?>"><a href="?page=newsletter_emails_logs&id=<?php echo $id; ?>"><?php esc_html_e('Logs', 'newsletter') ?></a></li>
```

### ⚫ XSS — `emails/edit-nav.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/edit-nav.php
+++ b/emails/edit-nav.php
@@ -20 +20 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_emails_versions' ? 'active' : '' ?>"><a href="?page=newsletter_emails_versions&id=<?php echo $id; ?>"><?php esc_html_e('Versions', 'newsletter') ?></a></li>
```

### ⚫ SQLI — `emails/emails.php:300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/emails.php
+++ b/emails/emails.php
@@ -300 +300 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $log )   /* never interpolate raw */
                 $log = $wpdb->get_row($wpdb->prepare("select * from {$wpdb->prefix}newsletter_logs where id=%d limit 1", (int) $_GET['id']));
```

### ⚫ XSS — `emails/logs.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/logs.php
+++ b/emails/logs.php
@@ -19 +19 @@
+// FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
 <h2><?php echo esc_html($email->subject); ?></h2>
```

### ⚫ XSS — `emails/nav.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/nav.php
+++ b/emails/nav.php
@@ -6 +6 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_emails_index' ? 'active' : '' ?>"><a href="?page=newsletter_emails_index"><?php esc_html_e('Newsletters', 'newsletter') ?></a></li>
```

### ⚫ XSS — `emails/nav.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/nav.php
+++ b/emails/nav.php
@@ -7 +7 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_emails_presets' ? 'active' : '' ?>"><a href="?page=newsletter_emails_presets"><?php esc_html_e('Templates', 'newsletter') ?></a></li>
```

### ⚫ XSS — `emails/nav.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/nav.php
+++ b/emails/nav.php
@@ -8 +8 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_emails_settings' ? 'active' : '' ?>"><a href="?page=newsletter_emails_settings"><?php esc_html_e('Settings', 'newsletter') ?></a></li>
```

### ⚫ XSS — `emails/nav.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/nav.php
+++ b/emails/nav.php
@@ -9 +9 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_emails_automated' ? 'active' : '' ?>"><a href="?page=newsletter_emails_automated"><?php esc_html_e('Recurring', 'newsletter') ?></a></li>
```

### ⚫ XSS — `emails/nav.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/nav.php
+++ b/emails/nav.php
@@ -10 +10 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_emails_autoresponder' ? 'active' : '' ?>"><a href="?page=newsletter_emails_autoresponder"><?php esc_html_e('Series', 'newsletter') ?></a></li>
```

### ⚫ XSS — `emails/new.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/new.php
+++ b/emails/new.php
@@ -149 +149 @@
+                        // FIX: esc_html( $theme_id )   /* or esc_attr / wp_kses_post depending on context */
                         <iframe src="<?php echo wp_nonce_url(home_url('/', is_ssl() ? 'https' : 'http') . '?na=emails-preview&id=' . urlencode($theme_id) . '&ts=' . time(), 'view'); ?>" height="700" style="width: 100%; border: 1px solid #ccc"></iframe>
```

### ⚫ XSS — `emails/presets-edit.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emails/presets-edit.php
+++ b/emails/presets-edit.php
@@ -34 +34 @@
+        // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
         <h2><?php echo esc_html($email->subject) ?></h2>
```

### ⚫ XSS — `header.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -280 +280 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_attr(($_SERVER['REQUEST_URI'] . '&news=' . urlencode($n['id']))) ?>" class="tnp-news-dismiss">&times;</a>
```

### ⚫ XSS — `header.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -386 +386 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_attr($_SERVER['REQUEST_URI']) . '&noheader=1&dismiss=rate' ?>" class="tnp-dismiss">&times;</a>
```

### ⚫ XSS — `header.php:392` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -392 +392 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_attr($_SERVER['REQUEST_URI']) . '&noheader=1&dismiss=rate' ?>" style="color: #666; font-weight: normal; font-size: .9em"><?php esc_html_e('Maybe later', 'newsletter') ?></a>
```

### ⚫ XSS — `header.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -402 +402 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_attr($_SERVER['REQUEST_URI']) . '&noheader=1&dismiss=newsletter-subscribe' ?>" class="tnp-dismiss">&times;</a>
```

### ⚫ XSS — `includes/antibot-subscription.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/antibot-subscription.php
+++ b/includes/antibot-subscription.php
@@ -84 +84 @@
+                // FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" name="nhr" value="' . esc_attr(sanitize_url($_SERVER['HTTP_REFERER'])) . '">';
```

### ⚫ XSS — `main/dashboard-nav.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/dashboard-nav.php
+++ b/main/dashboard-nav.php
@@ -5 +5 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_index'?'active':''?>"><a href="?page=newsletter_main_index"><?php esc_html_e('Overview', 'newsletter')?></a></li>
```

### ⚫ XSS — `main/dashboard-nav.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/dashboard-nav.php
+++ b/main/dashboard-nav.php
@@ -6 +6 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_flow'?'active':''?>"><a href="?page=newsletter_main_flow"><?php esc_html_e('Flow view', 'newsletter')?></a></li>
```

### ⚫ XSS — `main/nav.php:4` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/nav.php
+++ b/main/nav.php
@@ -4 +4 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_main' ? 'active' : '' ?>"><a href="?page=newsletter_main_main"><?php esc_html_e('General', 'newsletter') ?></a></li>
```

### ⚫ XSS — `main/nav.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/nav.php
+++ b/main/nav.php
@@ -5 +5 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_info' ? 'active' : '' ?>"><a href="?page=newsletter_main_info"><?php esc_html_e('Company', 'newsletter') ?></a></li>
```

### ⚫ XSS — `main/nav.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/nav.php
+++ b/main/nav.php
@@ -6 +6 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_main_welcome' ? 'active' : '' ?>"><a href="?page=newsletter_main_welcome"><?php esc_html_e('Setup Wizard', 'newsletter') ?></a></li>
```

### ⚫ XSS — `statistics/index-nav.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/statistics/index-nav.php
+++ b/statistics/index-nav.php
@@ -5 +5 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_statistics_index'?'active':''?>"><a href="?page=newsletter_statistics_index"><?php esc_html_e('Overview', 'newsletter')?></a></li>
```

### ⚫ XSS — `statistics/index-nav.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/statistics/index-nav.php
+++ b/statistics/index-nav.php
@@ -6 +6 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_statistics_newsletters'?'active':''?>"><a href="?page=newsletter_statistics_newsletters"><?php esc_html_e('Newsletters', 'newsletter')?></a></li>
```

### ⚫ XSS — `statistics/index-nav.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/statistics/index-nav.php
+++ b/statistics/index-nav.php
@@ -7 +7 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_statistics_settings'?'active':''?>"><a href="?page=newsletter_statistics_settings"><?php esc_html_e('Settings', 'newsletter')?></a></li>
```

### ⚫ XSS — `statistics/nav.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/statistics/nav.php
+++ b/statistics/nav.php
@@ -6 +6 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_statistics_view' ? 'active' : '' ?>"><a href="?page=newsletter_statistics_view&id=<?php echo (int) $email->id ?>"><?php esc_html_e('Overview', 'newsletter') ?></a></li>
```

### ⚫ XSS — `statistics/nav.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/statistics/nav.php
+++ b/statistics/nav.php
@@ -7 +7 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_statistics_view-urls' ? 'active' : '' ?>"><a href="?page=newsletter_statistics_view-urls&id=<?php echo (int) $email->id ?>"><?php esc_html_e('Links', 'newsletter') ?></a> <span class="tnp-pro-badge">Pro</span></li>
```

### ⚫ XSS — `statistics/nav.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/statistics/nav.php
+++ b/statistics/nav.php
@@ -8 +8 @@
+    // FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $p === 'newsletter_statistics_view-users' ? 'active' : '' ?>"><a href="?page=newsletter_statistics_view-users&id=<?php echo (int) $email->id ?>"><?php esc_html_e('Subscribers', 'newsletter') ?></a> <span class="tnp-pro-badge">Pro</span></li>
```

### ⚫ XSS — `users/edit-nav.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/users/edit-nav.php
+++ b/users/edit-nav.php
@@ -6 +6 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_users_edit'?'active':''?>"><a href="?page=newsletter_users_edit&id=<?php echo $user->id?>"><?php esc_html_e('General', 'newsletter')?></a></li>
```

### ⚫ XSS — `users/edit-nav.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/users/edit-nav.php
+++ b/users/edit-nav.php
@@ -7 +7 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_users_logs'?'active':''?>"><a href="?page=newsletter_users_logs&id=<?php echo $user->id?>"><?php esc_html_e('Logs', 'newsletter')?></a></li>
```

### ⚫ XSS — `users/edit-nav.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/users/edit-nav.php
+++ b/users/edit-nav.php
@@ -8 +8 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_users_newsletters'?'active':''?>"><a href="?page=newsletter_users_newsletters&id=<?php echo $user->id?>"><?php esc_html_e('Newsletters', 'newsletter')?></a></li>
```

### ⚫ XSS — `users/edit-nav.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/users/edit-nav.php
+++ b/users/edit-nav.php
@@ -9 +9 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <li class="<?php echo $_GET['page'] === 'newsletter_users_autoresponders'?'active':''?>"><a href="?page=newsletter_users_autoresponders&id=<?php echo $user->id?>"><?php esc_html_e('Autoresponders', 'newsletter')?></a></li>
```

---

```
======================================
Round Summary

Target:          newsletter
Version:         9.3.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      49  FalsePositives(x-verified): 36
Root Cause:      echo apply_filters('newsletter_view_message', $message);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
