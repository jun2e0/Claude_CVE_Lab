# Vulnerability Scan Report — `wc-ship-est` v2.1.21

- Generated: 2026-09-12 11:22:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `87bfed902c2e34b0b78cfc1d3d782d0486b0f4e5427dd8e17418f28c73f44b81`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 9 |
| 🔵 inconclusive_authgated | 55 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wse_functions.php:944` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -944 +944 @@
+                  // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                   Host <?php echo $_SERVER['HTTP_HOST'].'@'.$_SERVER['SERVER_ADDR']; ?><br>
```

### 🟡 XSS — `wse_functions.php:573` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -573 +573 @@
+// FIX: esc_html( $wc_methods )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo wse_get_methods($wc_methods,$wse_method); ?>
```

### 🟡 XSS — `wse_functions.php:577` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -577 +577 @@
+// FIX: esc_html( $wse_mn_days[$i] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='number' name='wse_mn_days[]' class='short regular-text' placeholder='Min Days' step='1' value="<?php if(isset($wse_mn_days[$i])) echo $wse_mn_days[$i]; ?>">
```

### 🟡 XSS — `wse_functions.php:588` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -588 +588 @@
+// FIX: esc_html( $wse_ctf[$i] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(isset($wse_ctf[$i])) $cutoff=$wse_ctf[$i]; else $cutoff=0; echo wse_num_list($cutoff);?>
```

### 🟡 XSS — `wse_functions.php:638` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -638 +638 @@
+// FIX: esc_html( $wse_bz_days[$i] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='text' name='wse_append_desc[]' placeholder='Days' value="<?php if(!empty($wse_bz_days[$i]) && empty($wse_append_desc[$i])) echo 'Business Days'; elseif(isset($wse_append_desc[$i])) echo $wse_append_desc[$i]; else echo 'Days'; ?>"> e.g. <i>Days</i> or <i>Business Days</i>
```

### 🟡 XSS — `wse_functions.php:659` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -659 +659 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 <input type='text' name='wse_prds_dsp[]' id='wse_prds_dsp<?php echo $i;?>' style='display:none;width:100%' value="<?php if(isset($prds_dsp[$i])) echo $prds_dsp[$i]; ?>" placeholder='Comma Separated Product Ids' onchange="wse_csv(this);">
```

### 🟡 XSS — `wse_functions.php:714` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -714 +714 @@
+// FIX: esc_html( $wc_prds )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo wse_get_prds($wc_prds,$wse_prd); ?>
```

### 🟡 XSS — `wse_functions.php:718` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -718 +718 @@
+// FIX: esc_html( $prd_mx_days[$i] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='number' name='wse_prd_mx_days[]' class='short regular-text' placeholder='Max Days' step='1' value="<?php if(isset($prd_mx_days[$i])) echo $prd_mx_days[$i]; ?>">
```

### 🟡 XSS — `wse_functions.php:770` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -770 +770 @@
+// FIX: esc_html( $wc_tags )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo wse_get_tags($wc_tags,$sel_tag); ?>
```

### 🟡 XSS — `wse_functions.php:774` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -774 +774 @@
+// FIX: esc_html( $tag_mx_days[$i] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='number' name='wse_tag_mx_days[]' class='short regular-text' placeholder='Max Days' step='1' value="<?php if(isset($tag_mx_days[$i])) echo $tag_mx_days[$i]; ?>">
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:196` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -196 +196 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_methods=array_map('sanitize_text_field',$_POST['wse_methods']); update_option('wse_methods',$wse_methods);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:197` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -197 +197 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_desc=array_map('sanitize_text_field',$_POST['wse_desc']); update_option('wse_desc',$wse_desc);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:198` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -198 +198 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_append_desc=array_map('sanitize_text_field',$_POST['wse_append_desc']); update_option('wse_append_desc',$wse_append_desc);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -200 +200 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_mn_days=array_map('sanitize_text_field',$_POST['wse_mn_days']); update_option('wse_mn_days',$wse_mn_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:201` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -201 +201 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_mx_days=array_map('sanitize_text_field',$_POST['wse_mx_days']); update_option('wse_mx_days',$wse_mx_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:202` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -202 +202 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_bz_days=array_map('sanitize_text_field',$_POST['wse_bz_days']); update_option('wse_bz_days',$wse_bz_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -204 +204 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_mon=array_map('sanitize_text_field',$_POST['wse_mon']); update_option('wse_mon',$wse_mon);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -205 +205 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_tue=array_map('sanitize_text_field',$_POST['wse_tue']); update_option('wse_tue',$wse_tue);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:206` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -206 +206 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_wed=array_map('sanitize_text_field',$_POST['wse_wed']); update_option('wse_wed',$wse_wed);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -207 +207 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_thu=array_map('sanitize_text_field',$_POST['wse_thu']); update_option('wse_thu',$wse_thu);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:208` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -208 +208 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_fri=array_map('sanitize_text_field',$_POST['wse_fri']); update_option('wse_fri',$wse_fri);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -209 +209 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_sat=array_map('sanitize_text_field',$_POST['wse_sat']); update_option('wse_sat',$wse_sat);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:210` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -210 +210 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_sun=array_map('sanitize_text_field',$_POST['wse_sun']); update_option('wse_sun',$wse_sun);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:211` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -211 +211 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_hol=array_map('sanitize_text_field',$_POST['wse_hol']); update_option('wse_hol',$wse_hol);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:213` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -213 +213 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $del_fri=array_map('sanitize_text_field',$_POST['wse_del_fri']); update_option('wse_del_fri',$del_fri);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:214` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -214 +214 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $del_sat=array_map('sanitize_text_field',$_POST['wse_del_sat']); update_option('wse_del_sat',$del_sat);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:215` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -215 +215 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $del_sun=array_map('sanitize_text_field',$_POST['wse_del_sun']); update_option('wse_del_sun',$del_sun);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:216` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -216 +216 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $del_hol=array_map('sanitize_text_field',$_POST['wse_del_hol']); update_option('wse_del_hol',$del_hol);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:218` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -218 +218 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_ctf=array_map('sanitize_text_field',$_POST['wse_ctf']); update_option('wse_ctf',$wse_ctf);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:219` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -219 +219 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_date=array_map('sanitize_text_field',$_POST['wse_date']); update_option('wse_date',$wse_date);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:221` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -221 +221 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prd_dsp=array_map('sanitize_text_field',$_POST['wse_prd_dsp']); update_option('wse_prd_dsp',$prd_dsp);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:223` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -223 +223 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prd_desc=array_map(function($s)use($desc_allow){return wp_kses($s,$desc_allow);},$_POST['wse_prd_desc']); update_option('wse_prd_desc',$prd_desc);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:225` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -225 +225 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prds_dsp=array_map('sanitize_text_field',$_POST['wse_prds_dsp']); update_option('wse_prds_dsp',$prds_dsp);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -226 +226 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prdx_dsp=array_map('sanitize_text_field',$_POST['wse_prdx_dsp']); update_option('wse_prdx_dsp',$prdx_dsp);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:228` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -228 +228 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_prds=array_map('sanitize_text_field',$_POST['wse_prds']); update_option('wse_prds',$wse_prds);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -229 +229 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prd_mn_days=array_map('sanitize_text_field',$_POST['wse_prd_mn_days']); update_option('wse_prd_mn_days',$prd_mn_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -230 +230 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prd_mx_days=array_map('sanitize_text_field',$_POST['wse_prd_mx_days']); update_option('wse_prd_mx_days',$prd_mx_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:231` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -231 +231 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prd_bk_days=array_map('sanitize_text_field',$_POST['wse_prd_bk_days']); update_option('wse_prd_bk_days',$prd_bk_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:233` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -233 +233 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_tags=array_map('sanitize_text_field',$_POST['wse_tags']); update_option('wse_tags',$wse_tags);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -234 +234 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $tag_mn_days=array_map('sanitize_text_field',$_POST['wse_tag_mn_days']); update_option('wse_tag_mn_days',$tag_mn_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:235` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -235 +235 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $tag_mx_days=array_map('sanitize_text_field',$_POST['wse_tag_mx_days']); update_option('wse_tag_mx_days',$tag_mx_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:236` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -236 +236 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $tag_bk_days=array_map('sanitize_text_field',$_POST['wse_tag_bk_days']); update_option('wse_tag_bk_days',$tag_bk_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:238` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -238 +238 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $dt_format=sanitize_text_field($_POST['dt_format']); update_option('wse_dt_format',$dt_format);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:239` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -239 +239 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $def_bk_days=intval($_POST['wse_def_bk_days']); update_option('wse_def_bk_days',$def_bk_days);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:240` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -240 +240 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $def_bk_desc=sanitize_text_field($_POST['wse_def_bk_desc']); update_option('wse_def_bk_desc',$def_bk_desc);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:242` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -242 +242 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $cart_ct=intval($_POST['wse_cart_ct']); update_option('wse_cart_ct',$cart_ct);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:243` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -243 +243 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $blo_ct=intval($_POST['wse_blo_ct']); update_option('wse_blo_ct',$blo_ct);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:244` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -244 +244 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $bli_ct=intval($_POST['wse_bli_ct']); update_option('wse_bli_ct',$bli_ct);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:246` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -246 +246 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $vac_begin=sanitize_text_field($_POST['wse_vac_begin']); update_option('wse_vac_begin',$vac_begin);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:247` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -247 +247 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $vac_end=sanitize_text_field($_POST['wse_vac_end']);     update_option('wse_vac_end',$vac_end);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:248` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -248 +248 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prds_vac=sanitize_text_field($_POST['wse_prds_vac']); update_option('wse_prds_vac',$prds_vac);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:249` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -249 +249 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prdx_vac=sanitize_text_field($_POST['wse_prdx_vac']); update_option('wse_prdx_vac',$prdx_vac);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:250` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -250 +250 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $prd_dsp_title=intval($_POST['wse_prd_dsp_title']); update_option('wse_prd_dsp_title',$prd_dsp_title);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -254 +254 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $conv_trk=sanitize_text_field($_POST['wse_conv_trk']); update_option('wse_conv_trk',$conv_trk);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:255` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -255 +255 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $aw_id=sanitize_text_field($_POST['wse_aw_id']); if(empty($aw_id)) $aw_id=sanitize_text_field($_POST['wse_aw_id']); update_option('wse_aw_id',$aw_id);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:256` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -256 +256 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $aw_label=sanitize_text_field($_POST['wse_aw_label']); if(empty($aw_label)) $aw_label=sanitize_text_field($_POST['wse_aw_label']); update_option('wse_aw_label',$aw_label);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:258` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -258 +258 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $rvw_prompt=sanitize_text_field($_POST['wse_rvw_prompt']); update_option('wse_reviews',$rvw_prompt);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:259` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -259 +259 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $merchant_id=sanitize_text_field($_POST['wse_merchant_id']); if(empty($merchant_id)) $merchant_id=sanitize_text_field($_POST['wse_merchant_id2']); update_option('wse_merchant_id',$merchant_id);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:260` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -260 +260 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       if(isset($_POST['wse_rvw_loc'])) $wse_rvw_loc=sanitize_text_field($_POST['wse_rvw_loc']); else $wse_rvw_loc=''; update_option('wse_reviews_opt',$wse_rvw_loc);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:262` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -262 +262 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_rvw_badge=sanitize_text_field($_POST['wse_rvw_badge']); update_option('wse_rvw_badge',$wse_rvw_badge);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:263` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -263 +263 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       if(isset($_POST['wse_rvw_badge_loc'])) $wse_rvw_badge_loc=sanitize_text_field($_POST['wse_rvw_badge_loc']); else $wse_rvw_badge_loc=''; update_option('wse_rvw_badge_loc',$wse_rvw_badge_loc);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:265` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -265 +265 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_holidays=sanitize_text_field($_POST['wse_holidays']); update_option('wse_holidays',$wse_holidays);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:267` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -267 +267 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_in_email=intval($_POST['wse_in_email']); update_option('wse_in_email',$wse_in_email);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:268` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -268 +268 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_in_email_desc=sanitize_text_field($_POST['wse_in_email_desc']); update_option('wse_in_email_desc',$wse_in_email_desc);
```

### 🔵 OPTIONS_WRITE — `wse_functions.php:270` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -270 +270 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $wse_uninstall=sanitize_text_field($_POST['wse_uninstall']); update_option('wse_uninstall',$wse_uninstall);
```

### ⚪ OPTIONS_WRITE — `wse_functions.php:469` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -469 +469 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       if(isset($_GET['wse_dismiss_upgrade'])) update_option('wse_dismiss_upgrade',$wse_version,'no');
```

## Cross-verified false positives

### ⚫ XSS — `wse_functions.php:953` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -953 +953 @@
+// FIX: esc_html( $wse_methods )   /* or esc_attr / wp_kses_post depending on context */
 Methods: <?php if(is_array($wse_methods)) echo count($wse_methods); else echo 0;?><br>
```

### ⚫ XSS — `wse_functions.php:1116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wse_functions.php
+++ b/wse_functions.php
@@ -1116 +1116 @@
+        // FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         wse_tab('<?php if(isset($_REQUEST['tab'])) echo sanitize_text_field($_REQUEST['tab']); else echo 'methods';?>');
```

---

```
======================================
Round Summary

Target:          wc-ship-est
Version:         2.1.21
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      66  FalsePositives(x-verified): 2
Root Cause:      Host <?php echo $_SERVER['HTTP_HOST'].'@'.$_SERVER['SERVER_ADDR']; ?><br>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
