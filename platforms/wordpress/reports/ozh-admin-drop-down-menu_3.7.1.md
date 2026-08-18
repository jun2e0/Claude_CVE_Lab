# Vulnerability Scan Report — `ozh-admin-drop-down-menu` v3.7.1

- Generated: 2026-08-18 07:41:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9c69aa5144dcba4bc6525b07e42c8f1d6c546f89fc0ad5369a070cbb09a6b1ac`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 7 |
| ⚪ needs_review | 12 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/adminmenu.css.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -100 +100 @@
+	// FIX: esc_html( $grad )   /* or esc_attr / wp_kses_post depending on context */
 	background:<?php echo $grad; ?> <?php if (!$nograd) { ?>url(<?php echo $plugin; ?>images/grad-trans.png) repeat-x <?php echo $dir; ?> top<?php } ?>;
```

### 🟠 XSS — `inc/adminmenu.css.php:127` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -127 +127 @@
+	// FIX: esc_html( $grad )   /* or esc_attr / wp_kses_post depending on context */
 	background: <?php echo $grad; ?> <?php if (!$nograd) { ?>url(<?php echo $plugin; ?>images/grad-trans.png) repeat-x <?php echo $dir; ?> -5px<?php } ?>;
```

### 🟠 XSS — `inc/adminmenu.css.php:179` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -179 +179 @@
+	// FIX: esc_html( $plugin )   /* or esc_attr / wp_kses_post depending on context */
 	background-image: url(<?php echo $plugin; ?>images/comment-stalk-<?php echo ($dir == 'left' ? 'fresh' : 'rtl'); ?>.gif);
```

### 🟠 XSS — `inc/adminmenu.css.php:317` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -317 +317 @@
+	// FIX: esc_html( $plugin )   /* or esc_attr / wp_kses_post depending on context */
 	background-image:url(<?php echo $plugin; ?>images/cog.png);
```

### 🟠 XSS — `inc/adminmenu.css.php:325` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -325 +325 @@
+		// FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
 		echo "#oamsub_$link a {background-image:url($plugin/images/$icon.png);}\n";
```

### 🟡 XSS — `inc/adminmenu.css.php:240` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -240 +240 @@
+// FIX: esc_html( $admin )   /* or esc_attr / wp_kses_post depending on context */
 #oam_menu-site div.wp-menu-image {background:transparent url(<?php echo $admin; ?>images/menu.png) -363px -35px no-repeat;}
```

### 🟡 XSS — `inc/adminmenu.css.php:244` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -244 +244 @@
+// FIX: esc_html( $admin )   /* or esc_attr / wp_kses_post depending on context */
 #oam_menu-posts div.wp-menu-image {background:transparent url(<?php echo $admin; ?>images/menu.png) -272px -35px no-repeat;}
```

### 🟡 XSS — `inc/adminmenu.css.php:248` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -248 +248 @@
+// FIX: esc_html( $admin )   /* or esc_attr / wp_kses_post depending on context */
 #oam_menu-links div.wp-menu-image {background:transparent url(<?php echo $admin; ?>images/menu.png) -91px -35px no-repeat;}
```

### 🟡 XSS — `inc/adminmenu.css.php:252` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -252 +252 @@
+// FIX: esc_html( $admin )   /* or esc_attr / wp_kses_post depending on context */
 #oam_menu-comments div.wp-menu-image {background:transparent url(<?php echo $admin; ?>images/menu.png) -31px -35px no-repeat;}
```

### 🟡 XSS — `inc/adminmenu.css.php:256` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -256 +256 @@
+// FIX: esc_html( $admin )   /* or esc_attr / wp_kses_post depending on context */
 #oam_menu-plugins div.wp-menu-image {background:transparent url(<?php echo $admin; ?>images/menu.png) -181px -35px no-repeat;}
```

### 🟡 XSS — `inc/adminmenu.css.php:260` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -260 +260 @@
+// FIX: esc_html( $admin )   /* or esc_attr / wp_kses_post depending on context */
 #oam_menu-tools div.wp-menu-image {background:transparent url(<?php echo $admin; ?>images/menu.png) -211px -35px no-repeat;}
```

### 🟡 XSS — `inc/adminmenu.css.php:264` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -264 +264 @@
+// FIX: esc_html( $admin )   /* or esc_attr / wp_kses_post depending on context */
 #oam_menu-settings div.wp-menu-image {background:transparent url(<?php echo $admin; ?>images/menu.png) -241px -35px no-repeat;}
```

### ⚪ XSS — `inc/adminmenu.css.php:89` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -89 +89 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	<?php echo $dir; ?>:0px;
```

### ⚪ XSS — `inc/adminmenu.css.php:95` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -95 +95 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	padding-<?php echo $dir; ?>:8px;
```

### ⚪ XSS — `inc/adminmenu.css.php:111` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -111 +111 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	float: <?php echo $dir; ?>;
```

### ⚪ XSS — `inc/adminmenu.css.php:164` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -164 +164 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	text-align:<?php echo $dir; ?>;
```

### ⚪ XSS — `inc/adminmenu.css.php:172` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -172 +172 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	<?php echo $dir; ?>: auto;
```

### ⚪ XSS — `inc/adminmenu.css.php:177` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -177 +177 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	margin-<?php echo $dir; ?>: 0.1em;
```

### ⚪ XSS — `inc/adminmenu.css.php:181` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -181 +181 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	background-position: <?php echo ($dir == 'left' ? '-243' : '-67'); ?>px bottom;
```

### ⚪ XSS — `inc/adminmenu.css.php:186` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -186 +186 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	background-position: <?php echo ($dir == 'left' ? '-2' : '-307'); ?>px bottom;
```

### ⚪ XSS — `inc/adminmenu.css.php:191` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -191 +191 @@
+	// FIX: esc_html( $opdir )   /* or esc_attr / wp_kses_post depending on context */
 	<?php echo $opdir; ?>: -0.5em;
```

### ⚪ XSS — `inc/adminmenu.css.php:214` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -214 +214 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	float:<?php echo $dir; ?>;
```

### ⚪ XSS — `inc/adminmenu.css.php:312` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -312 +312 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	padding-<?php echo $dir; ?>:22px;
```

### ⚪ XSS — `inc/adminmenu.css.php:314` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -314 +314 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	background-position:<?php echo ($dir == 'left' ? '3px' : '97%'); ?> center;
```

## Cross-verified false positives

### ⚫ XSS — `inc/options.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -22 +22 @@
+	// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<pre>".wp_ozh_adminmenu_sanitize(print_r($_POST,true))."</pre>";
```

### ⚫ XSS — `inc/adminmenu.css.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -156 +156 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	<?php echo $dir; ?>: -999em; /* using left instead of display to hide menus because display: none isn't read by screen readers */
```

### ⚫ XSS — `inc/adminmenu.css.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/adminmenu.css.php
+++ b/inc/adminmenu.css.php
@@ -220 +220 @@
+	// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 	padding:<?php echo ($dir == 'left' ? '0 5px 0 1px' : '0 1px 0 5px'); ?>; /* override #ozhmenu a's padding:0 10 */
```

### ⚫ XSS — `inc/options.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -22 +22 @@
+	// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<pre>".wp_ozh_adminmenu_sanitize(print_r($_POST,true))."</pre>";
```

---

```
======================================
Round Summary

Target:          ozh-admin-drop-down-menu
Version:         3.7.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 4
Root Cause:      background:<?php echo $grad; ?> <?php if (!$nograd) { ?>url(<?php echo $plugin; 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
