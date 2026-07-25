# Vulnerability Scan Report — `wp-auto-affiliate-links` v6.9.1

- Generated: 2026-07-25 06:27:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `672d1f9036d85bea6443604f2dd43456a26ca7855946ca477d28a2904f6bedf7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 10 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `aal_generatedlinks.php:176` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/aal_generatedlinks.php
+++ b/aal_generatedlinks.php
@@ -176 +176 @@
-			if($pn>0) { $uparams['pn'] = 0; echo '&nbsp;&nbsp;<a href="?'. http_build_query($uparams) .'"><< First</a>&nbsp;&nbsp;'; }		
+			// FIX: esc_html( $pn )   /* or esc_attr / wp_kses_post depending on context */
+			if($pn>0) { $uparams['pn'] = 0; echo '&nbsp;&nbsp;<a href="?'. http_build_query($uparams) .'"><< First</a>&nbsp;&nbsp;'; }
```

### 🟠 XSS — `aal_generatedlinks.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/aal_generatedlinks.php
+++ b/aal_generatedlinks.php
@@ -177 +177 @@
-			if($pn>0) { $uparams['pn'] = $pn - 1; echo '&nbsp;&nbsp;<a href="?'. http_build_query($uparams) .'">< Previous</a>&nbsp;&nbsp;'; }		
+			// FIX: esc_html( $pn )   /* or esc_attr / wp_kses_post depending on context */
+			if($pn>0) { $uparams['pn'] = $pn - 1; echo '&nbsp;&nbsp;<a href="?'. http_build_query($uparams) .'">< Previous</a>&nbsp;&nbsp;'; }
```

### 🟠 XSS — `aal_generatedlinks.php:181` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/aal_generatedlinks.php
+++ b/aal_generatedlinks.php
@@ -181 +181 @@
+			// FIX: esc_html( $pno )   /* or esc_attr / wp_kses_post depending on context */
 			if($pno > $rof + $rdl ) { $uparams['pn'] = $pn + 1; echo '&nbsp;&nbsp;<a href="?'. http_build_query($uparams) .'">Next ></a>&nbsp;&nbsp;'; }
```

### 🟠 XSS — `aal_generatedlinks.php:182` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/aal_generatedlinks.php
+++ b/aal_generatedlinks.php
@@ -182 +182 @@
+			// FIX: esc_html( $pno )   /* or esc_attr / wp_kses_post depending on context */
 			if($pno > $rof + $rdl ) { $uparams['pn'] = floor($pno / $rdl); echo '&nbsp;&nbsp;<a href="?'. http_build_query($uparams) .'">Last >></a>'; }
```

### 🟠 LFI — `modules/awin/awin.php:109` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/modules/awin/awin.php
+++ b/modules/awin/awin.php
@@ -109 +109 @@
+            // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
             $handle = fopen($_FILES['aal_awinfeed']['tmp_name'], "r");
```

### 🟠 LFI — `modules/cj/cj.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/modules/cj/cj.php
+++ b/modules/cj/cj.php
@@ -159 +159 @@
+		// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 		$handle = fopen($_FILES['aal_cjfeed']['tmp_name'], "r");
```

### 🟠 LFI — `modules/shareasale/shareasale.php:133` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/modules/shareasale/shareasale.php
+++ b/modules/shareasale/shareasale.php
@@ -133 +133 @@
+		// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 		$handle = fopen($_FILES['aal_shareasalefeed']['tmp_name'], "r");
```

### 🟡 SQLI — `aal_stats.php:327` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/aal_stats.php
+++ b/aal_stats.php
@@ -327 +327 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
 $myrows = $wpdb->get_results( "SELECT id,link,keywords,meta,stats FROM ". $table_name  ." WHERE `link` =  '" . $link ."' ");
```

### 🟢 SQLI — `WP-auto-affiliate-links.php:349` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/WP-auto-affiliate-links.php
+++ b/WP-auto-affiliate-links.php
@@ -349 +349 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $check )   /* never interpolate raw */
 $check = $wpdb->get_results( "SELECT * FROM ". $table_name ." WHERE link = '". $aal_link ."' " );
```

### 🟢 XSS — `WP-auto-affiliate-links.php:666` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/WP-auto-affiliate-links.php
+++ b/WP-auto-affiliate-links.php
@@ -666 +666 @@
+// FIX: esc_html( $apikey )   /* or esc_attr / wp_kses_post depending on context */
 <button type="button" <?php if(!$apikey) echo 'disabled'; ?> id="aal_get_ai_suggestions" class="button secondary" style="margin-left: 10px;">
```

### 🟢 XSS — `WP-auto-affiliate-links.php:670` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/WP-auto-affiliate-links.php
+++ b/WP-auto-affiliate-links.php
@@ -670 +670 @@
+// FIX: esc_html( $apikey )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(!$apikey) echo 'API Key is required for keyword suggestions based on URL. Please go to our website to <a href="https://autoaffiliatelinks.com/wp-auto-affiliate-links-pro/">get your API Key</a>.'; ?>
```

### 🟢 SQLI — `aal_ajax.php:118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/aal_ajax.php
+++ b/aal_ajax.php
@@ -118 +118 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $check )   /* never interpolate raw */
 $check = $wpdb->get_results( "SELECT * FROM ". $table_name ." WHERE link = '". $aal_link ."' " );
```

### 🟢 LFI — `aal_apimanagement.php:174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/aal_apimanagement.php
+++ b/aal_apimanagement.php
@@ -174 +174 @@
+// FIX: use an allowlist; validate_file($validcheck) and restrict to a known base dir
 $validcheck = @file_get_contents('https://api.autoaffiliatelinks.com/apivalidate.php?apikey='. urlencode($apikey), false, $vc_ctx );
```

### 🟢 XSS — `aal_apimanagement.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/aal_apimanagement.php
+++ b/aal_apimanagement.php
@@ -190 +190 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 Enter your API key/Licence/Redemption code here: <input type="text" name="aal_apikey" value="<?php echo get_option('aal_apikey'); ?>" />
```

### 🟢 XSS — `aal_apimanagement.php:214` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/aal_apimanagement.php
+++ b/aal_apimanagement.php
@@ -214 +214 @@
+// FIX: esc_html( $apikey )   /* or esc_attr / wp_kses_post depending on context */
 <br /><!-- <?php if($apikey) { ?>Your API key is <?php echo $valid->status; ?> <?php } ?> -->
```

### 🟢 XSS — `aal_generatedlinks.php:26` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/aal_generatedlinks.php
+++ b/aal_generatedlinks.php
@@ -26 +26 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <div id="aal_apikey" data-apikey="<?php echo get_option('aal_apikey'); ?>" ></div>
```

### 🟢 LFI — `aal_urlcheck.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $url)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/aal_urlcheck.php
+++ b/aal_urlcheck.php
@@ -60 +60 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = @fopen($url,'r');
```

### 🟢 SQLI — `classes/link.php:123` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/classes/link.php
+++ b/classes/link.php
@@ -123 +123 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
 $myrows = $wpdb->get_results("SELECT * FROM " . $table_name . $search_sql . $ordersql . $paginationsql);
```

### 🔵 OPEN_REDIRECT — `WP-auto-affiliate-links.php:363` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/WP-auto-affiliate-links.php
+++ b/WP-auto-affiliate-links.php
@@ -363 +363 @@
-		wp_redirect($redirect_url);	
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
+		wp_redirect($redirect_url);
```

### 🔵 XSS — `WP-auto-affiliate-links.php:433` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/WP-auto-affiliate-links.php
+++ b/WP-auto-affiliate-links.php
@@ -433 +433 @@
+			// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\"" .  $row->keywords . "\"" . $separator . "\"" . $row->link ."\"" . $separator . "\"" . $ltitle . "\"" . $separator . "\"" . $lsamelink . "\"" . $separator . "\"" . $ldisclosureoff . "\"" . $separator . "\"" . $row->stats ."\"" ."\n";
```

### 🔵 LFI — `modules/customfeed.php:83` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/customfeed.php
+++ b/modules/customfeed.php
@@ -83 +83 @@
+				// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 				$handle = fopen($_FILES['aal_import_file']['tmp_name'], "r");
```

### 🟣 BROKEN_ACCESS_CONTROL — `aal_cache.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aal_cache_set`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler aal_cache_set_func() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['aalcachesetnonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `aal_cache.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aal_cache_get`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler aal_cache_get_func() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['aalcachegetnonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `aal_cache.php:6` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aal_cache_set`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax aal_cache_set_func() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `aal_cache.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aal_cache_get`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax aal_cache_get_func() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `aal_install.php:260` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aal_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax aalDismissNotice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `aal_stats.php:292` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aal_stats_save`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler aal_url_stats_save_action() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['aalstatssavenonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `aal_stats.php:291` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aal_stats_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax aal_url_stats_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `WP-auto-affiliate-links.php:261` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aal_update_exclude_posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax aalUpdateExcludePosts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/amazon/amazon.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aal_amazon_get`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler aal_amazon_ajax() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['aalamazonnonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/amazon/amazon.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aal_amazon_get`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax aal_amazon_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `aal_ajax.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/aal_ajax.php
+++ b/aal_ajax.php
@@ -374 +374 @@
+// FIX: wp_http_validate_url( $api_response ) + host allowlist before the request
 $api_response = wp_remote_post($api_url, [
```

### ⚫ SSRF — `modules/amazon/amazon.php:304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/amazon/amazon.php
+++ b/modules/amazon/amazon.php
@@ -304 +304 @@
+// FIX: wp_http_validate_url( $api_response ) + host allowlist before the request
 $api_response = wp_remote_post( $url, $args );
```

---

```
======================================
Round Summary

Target:          wp-auto-affiliate-links
Version:         6.9.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      31  FalsePositives(x-verified): 2
Root Cause:      if($pn>0) { $uparams['pn'] = 0; echo '&nbsp;&nbsp;<a href="?'. http_build_query(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
