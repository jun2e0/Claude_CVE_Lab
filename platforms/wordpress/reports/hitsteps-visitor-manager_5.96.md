# Vulnerability Scan Report — `hitsteps-visitor-manager` v5.96

- Generated: 2026-08-28 00:29:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `69325ca5e8ab73d6306122b8f90b71545b4ae6c3e866387971e01368f1b0146d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 4 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### 🟠 XSS — `hitsteps.php:158` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -158 +158 @@
+		// FIX: esc_html( $ipemail )   /* or esc_attr / wp_kses_post depending on context */
 		_hs_uniqueid='<?php echo addslashes($ipemail); ?>';
```

### 🟠 XSS — `hitsteps.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -159 +159 @@
+		// FIX: esc_html( $ipname )   /* or esc_attr / wp_kses_post depending on context */
 		ipname='<?php echo addslashes($ipname); ?>';
```

### ⚪ XSS — `admin-settings-page.php:78` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-settings-page.php
+++ b/admin-settings-page.php
@@ -78 +78 @@
+								// FIX: esc_html( $hitsteps_posted_mode )   /* or esc_attr / wp_kses_post depending on context */
 								<button id="hs-signup-tab" type="button" class="hs-auth-tab<?php if ($hitsteps_posted_mode!='loyal') { ?> is-active<?php } ?>" role="tab" tabindex="<?php echo $hitsteps_posted_mode!='loyal' ? '0' : '-1'; ?>" aria-selected="<?php echo $hitsteps_posted_mode!='loyal' ? 'true' : 'false'; ?>" aria-controls="hs-signup-panel" data-hs-auth-tab="signup"><?php echo __("Create account",'hitsteps-visitor-manager');?></button>
```

### ⚪ XSS — `admin-settings-page.php:79` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-settings-page.php
+++ b/admin-settings-page.php
@@ -79 +79 @@
+								// FIX: esc_html( $hitsteps_posted_mode )   /* or esc_attr / wp_kses_post depending on context */
 								<button id="hs-login-tab" type="button" class="hs-auth-tab<?php if ($hitsteps_posted_mode=='loyal') { ?> is-active<?php } ?>" role="tab" tabindex="<?php echo $hitsteps_posted_mode=='loyal' ? '0' : '-1'; ?>" aria-selected="<?php echo $hitsteps_posted_mode=='loyal' ? 'true' : 'false'; ?>" aria-controls="hs-login-panel" data-hs-auth-tab="login"><?php echo __("Existing account",'hitsteps-visitor-manager');?></button>
```

### ⚪ XSS — `admin-settings-page.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-settings-page.php
+++ b/admin-settings-page.php
@@ -151 +151 @@
+				// FIX: esc_html( $hitsteps_settings_action )   /* or esc_attr / wp_kses_post depending on context */
 				<form method="POST" action="<?php echo $hitsteps_settings_action; ?>">
```

### ⚪ XSS — `hitsteps.php:233` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -233 +233 @@
+// FIX: esc_html( $stats_widget )   /* or esc_attr / wp_kses_post depending on context */
 hstc.src='https://edgecdnplus.com/code?<?php echo $stats_widget; ?>code=<?php echo substr($option['code'],0,32); ?>';
```

### ⚪ XSS — `hitsteps.php:244` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -244 +244 @@
+// FIX: esc_html( $option['code'] )   /* or esc_attr / wp_kses_post depending on context */
 <noscript><img src="https://edgecdnplus.com/code?mode=img&amp;code=<?php echo substr($option['code'],0,32); ?><?php echo $htmlpar; ?>" alt="Non-javascript browsers support" border='0' width='1' height='1' /></noscript>
```

### ⚪ XSS — `hitsteps.php:1516` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -1516 +1516 @@
+// FIX: esc_html( $option['code'] )   /* or esc_attr / wp_kses_post depending on context */
 <script src="//hitsteps.pro/api/widget_stats.php?code=<?php echo $option['code']; ?>&lang=<?php echo $instance['lang']; ?><?php if (!$instance['hitsteps_online']) { ?>&online=yes<?php } ?><?php if (!$instance['hitsteps_visit']) { ?>&visit=yes<?php } ?><?php if (!$instance['hitsteps_pageview']) { ?>&pageview=yes<?php } ?><?php if (!$instance['hitsteps_unique']) { ?>&unique=yes<?php } ?><?php if (!$instance['hitsteps_returning']) { ?>&returning=yes<?php } ?><?php if (!$instance['hitsteps_new_visit']) { ?>&new_visit=yes<?php } ?><?php if (!$instance['hitsteps_yesterday_visit']) { ?>&yesterday_visit=yes<?php } ?><?php if (!$instance['hitsteps_yesterday_pageview']) { ?>&yesterday_pageview=yes<?php } ?><?php if (!$instance['hitsteps_yesterday_unique']) { ?>&yesterday_unique=yes<?php } ?><?php if (!$instance['hitsteps_yesterday_return']) { ?>&yesterday_return=yes<?php } ?><?php if (!$instance['hitsteps_yesterday_new_visit']) { ?>&yesterday_new_visit=yes<?php } ?><?php if (!$instance['hitsteps_total_visit']) { ?>&total_visit=yes<?php } ?><?php if (!$instance['hitsteps_total_pageview']) { ?>&total_pageview=yes<?php } ?>"></script>
```

### 🔶 XSS — `hitsteps.php:158` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=siteurl)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `hitsteps.php:159` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=siteurl)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `hitsteps.php:161` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=siteurl)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `hitsteps.php:162` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=siteurl)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `hitsteps.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $conf)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -428 +428 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 {update_option('hst_setting',$conf);}
```

### ⚫ XSS — `hitsteps.php:467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -467 +467 @@
+			// FIX: esc_html( $option['code'] )   /* or esc_attr / wp_kses_post depending on context */
 			<script src="https://www.hitsteps.com/dontcountme?code=<?php echo $option['code']; ?>"></script>
```

### ⚫ XSS — `hitsteps.php:468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -468 +468 @@
+			// FIX: esc_html( $option['code'] )   /* or esc_attr / wp_kses_post depending on context */
 			<script src="https://edgecdnplus.com/dontcountme?code=<?php echo $option['code']; ?>"></script>
```

### ⚫ AUTH_BYPASS — `hitsteps.php:783` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches loose_secret_compare, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -783 +783 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 if ($password==''){$magic_error=1;$error_msg[]=__("Password cannot be empty",'hitsteps-visitor-manager');}
```

### ⚫ XSS — `hitsteps.php:966` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -966 +966 @@
-	<iframe scrollable='no' scrolling="no"  name="hitsteps-stat-map" frameborder="0" style="background-color: #fff; border: 1px solid #A4A2A3;" margin="0" padding="0" marginheight="0" marginwidth="0" width="100%" height="320" src="<?php echo $purl; ?>hitsteps.pro/widget/wp-map.php?code=<?php echo $option['code']; echo $mapmode; ?><?php if( round($option['igac'])==1) { ?>&cookieblock=1<?php } ?>">	
+	// FIX: esc_html( $purl )   /* or esc_attr / wp_kses_post depending on context */
+	<iframe scrollable='no' scrolling="no"  name="hitsteps-stat-map" frameborder="0" style="background-color: #fff; border: 1px solid #A4A2A3;" margin="0" padding="0" marginheight="0" marginwidth="0" width="100%" height="320" src="<?php echo $purl; ?>hitsteps.pro/widget/wp-map.php?code=<?php echo $option['code']; echo $mapmode; ?><?php if( round($option['igac'])==1) { ?>&cookieblock=1<?php } ?>">
```

### ⚫ XSS — `hitsteps.php:969` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -969 +969 @@
+		// FIX: esc_html( $option['code'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="https://www.hitsteps.com/login-code.php?code=<?php echo $option['code']; ?>">
```

### ⚫ XSS — `hitsteps.php:1034` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -1034 +1034 @@
-	<iframe scrollable="no" scrolling="no"  name="hitsteps-stat" frameborder="0" style="background-color: #fff; border: 1px solid #A4A2A3;" margin="0" padding="0" marginheight="0" marginwidth="0" width="100%" height="420" src="<?php echo $purl; ?>hitsteps.pro/widget/wp3.2.php?code=<?php echo $option['code']; ?><?php if( round($option['igac'])==1) { ?>&cookieblock=1<?php } ?>">	
+	// FIX: esc_html( $purl )   /* or esc_attr / wp_kses_post depending on context */
+	<iframe scrollable="no" scrolling="no"  name="hitsteps-stat" frameborder="0" style="background-color: #fff; border: 1px solid #A4A2A3;" margin="0" padding="0" marginheight="0" marginwidth="0" width="100%" height="420" src="<?php echo $purl; ?>hitsteps.pro/widget/wp3.2.php?code=<?php echo $option['code']; ?><?php if( round($option['igac'])==1) { ?>&cookieblock=1<?php } ?>">
```

### ⚫ XSS — `hitsteps.php:1038` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -1038 +1038 @@
+		// FIX: esc_html( $option['code'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="https://www.hitsteps.com/login-code.php?code=<?php echo $option['code']; ?>">
```

### ⚫ XSS — `hitsteps.php:1096` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -1096 +1096 @@
+	// FIX: esc_html( $purl )   /* or esc_attr / wp_kses_post depending on context */
 	<iframe name="hitsteps-stat-mini" frameborder="0" style="background-color: #fff; border: 1px solid #A4A2A3;" margin="0" padding="0" marginheight="0" marginwidth="0" width="100%" height="420" src="<?php echo $purl; ?>hitsteps.pro/widget/wp-dashboard.php?code=<?php echo $option['code']; ?><?php if( round($option['igac'])==1) { ?>&cookieblock=1<?php } ?>">
```

### ⚫ XSS — `hitsteps.php:1099` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -1099 +1099 @@
+		// FIX: esc_html( $option['code'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="https://www.hitsteps.com/login-code.php?code=<?php echo $option['code']; ?>">
```

### ⚫ XSS — `admin-settings-page.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin-settings-page.php
+++ b/admin-settings-page.php
@@ -96 +96 @@
+										// FIX: esc_html( $_POST['magic'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input id="hs-signup-email" type="email" name="magic[email]" autocomplete="email" required value="<?php if (isset($_POST['magic']['email'])) { echo htmlspecialchars(stripslashes($_POST['magic']['email']),ENT_QUOTES,'UTF-8'); } else { echo htmlspecialchars($current_user->user_email,ENT_QUOTES,'UTF-8'); } ?>">
```

### ⚫ XSS — `admin-settings-page.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin-settings-page.php
+++ b/admin-settings-page.php
@@ -104 +104 @@
+										// FIX: esc_html( $_POST['magic'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input id="hs-signup-nickname" type="text" name="magic[nickname]" autocomplete="nickname" required value="<?php if (isset($_POST['magic']['nickname'])) { echo htmlspecialchars(stripslashes($_POST['magic']['nickname']),ENT_QUOTES,'UTF-8'); } else { echo htmlspecialchars($current_user->display_name,ENT_QUOTES,'UTF-8'); } ?>">
```

### ⚫ XSS — `admin-settings-page.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin-settings-page.php
+++ b/admin-settings-page.php
@@ -108 +108 @@
+										// FIX: esc_html( $_POST['magic'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input id="hs-signup-referrer" type="text" name="magic[refhow]" value="<?php if (isset($_POST['magic']['refhow'])) { echo htmlspecialchars(stripslashes($_POST['magic']['refhow']),ENT_QUOTES,'UTF-8'); } ?>">
```

### ⚫ XSS — `admin-settings-page.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin-settings-page.php
+++ b/admin-settings-page.php
@@ -134 +134 @@
+										// FIX: esc_html( $_POST['magic'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input id="hs-login-email" type="email" name="magic[email]" autocomplete="username" required value="<?php if (isset($_POST['magic']['email'])) { echo htmlspecialchars(stripslashes($_POST['magic']['email']),ENT_QUOTES,'UTF-8'); } else { echo htmlspecialchars($current_user->user_email,ENT_QUOTES,'UTF-8'); } ?>">
```

### ⚫ XSS — `hitsteps.php:1293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/hitsteps.php
+++ b/hitsteps.php
@@ -1293 +1293 @@
+// FIX: esc_html( $option['code'] )   /* or esc_attr / wp_kses_post depending on context */
 var hschatcs='www.';if (document.location.protocol=='https:') hschatcs='';hschatcsrc=document.location.protocol+'//edgecdnplus.com/online?code=<?php echo $option['code']; ?>&lang=<?php echo urlencode($instance['lang']); ?>&img=<?php echo urlencode($instance['wd_img']); ?>&off=<?php echo urlencode($instance['wd_off']); ?>';
```

---

```
======================================
Round Summary

Target:          hitsteps-visitor-manager
Version:         5.96
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 15
Root Cause:      _hs_uniqueid='<?php echo addslashes($ipemail); ?>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
