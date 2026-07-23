# Vulnerability Scan Report — `webpushr-web-push-notifications` v4.39.0

- Generated: 2026-07-23 13:35:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `11b24e6535475020b0c2d3e5da4c87477e3e831339f16676be20f4ae02e63952`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `include/webpushr_functions.php:495` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/webpushr_functions.php
+++ b/include/webpushr_functions.php
@@ -495 +495 @@
+			// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input type='checkbox' " . ( ( ((! get_option( 'wpp_default_for_post' ) || get_option( 'wpp_default_for_post' ) == 'on') && $post->post_status != 'publish' && $post->post_status != 'future') || ((! get_option( 'wpp_default_for_post_update' ) || get_option( 'wpp_default_for_post_update' ) == 'on') && $post->post_status == 'publish') || ( get_post_meta($post->ID,'wpp_send_notification_for_new_post',true) && $post->post_status == 'future')  ) ? "checked='checked'" : "") ." value='1'  name='wpp_send_new_post_notification' id='wpp_send_new_post_notification' /> Send Web Push Notification</label>";
```

### 🟢 XSS — `include/webpushr_functions.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/webpushr_functions.php
+++ b/include/webpushr_functions.php
@@ -67 +67 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 webpushr('setup',{'key':'<?php echo get_option( 'webpushr_public_key' ); ?>'});
```

### 🟢 XSS — `include/webpushr_functions.php:513` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/webpushr_functions.php
+++ b/include/webpushr_functions.php
@@ -513 +513 @@
+// FIX: esc_html( $webpushr_notification_title )   /* or esc_attr / wp_kses_post depending on context */
 echo "<p style='margin-top:1em'><label><strong>Notification Title</strong></label><input type='text' style='width:100%; class='webpushr-metabox'  name='webpushr_notification_title' value='". $webpushr_notification_title . "'></input></p>";
```

### 🟢 XSS — `include/webpushr_functions.php:517` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/webpushr_functions.php
+++ b/include/webpushr_functions.php
@@ -517 +517 @@
+// FIX: esc_html( $webpushr_notification_body )   /* or esc_attr / wp_kses_post depending on context */
 echo "<p style='margin-top:1em'><label><strong>Notification Message</strong></label><textarea style='width:100%; resize:none' class='webpushr-metabox' rows='5' name='webpushr_notification_body'>". $webpushr_notification_body ."</textarea></p>";
```

### 🟢 XSS — `include/webpushr_functions.php:529` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/webpushr_functions.php
+++ b/include/webpushr_functions.php
@@ -529 +529 @@
+// FIX: esc_html( $selectedSegments )   /* or esc_attr / wp_kses_post depending on context */
 ?><label> <input <?php  if( $selectedSegments &&  in_array($seg['id'],$selectedSegments) ) { ?> checked <?php } ?> type="checkbox" name="webpushr_segment[]" value="<?php echo $seg['id'];?>" class="webpushr-metabox"> <?php echo $segment_name; ?></label><br /><?php
```

### ⚪ OPEN_REDIRECT — `include/webpushr_functions.php:705` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/webpushr_functions.php
+++ b/include/webpushr_functions.php
@@ -705 +705 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $post, home_url() ) )
 		wp_redirect("?p=" . (($post->post_parent) ?: $post_id) . "&action=webpushr-preview");
```

### ⚪ XSS — `include/webpushr_preview.php:183` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/webpushr_preview.php
+++ b/include/webpushr_preview.php
@@ -183 +183 @@
+                                 // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                                  <?= $_SERVER['HTTP_HOST'];?> • now
```

### ⚪ XSS — `include/webpushr_preview.php:225` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/webpushr_preview.php
+++ b/include/webpushr_preview.php
@@ -225 +225 @@
+                                 // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                                  <div data-v-45c87718="" class="domain-block"><?= $_SERVER['HTTP_HOST']; ?></div>
```

### ⚪ XSS — `include/webpushr_preview.php:253` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/webpushr_preview.php
+++ b/include/webpushr_preview.php
@@ -253 +253 @@
+                                 // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                                  <span class="androidNotificationBrowser">Chrome • <?= $_SERVER['HTTP_HOST'];?> • now</span>
```

### ⚪ XSS — `include/webpushr_stats.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/webpushr_stats.php
+++ b/include/webpushr_stats.php
@@ -20 +20 @@
+                // FIX: esc_html( $status['response_array'] )   /* or esc_attr / wp_kses_post depending on context */
                 <h6 class="webpushr_13fw3_m-0"><img class="wpp_warning_icon" src="<?php echo plugins_url("images/wpp_warning.png", __DIR__);?>"> <?php echo $status['response_array']['subscription_status']['description'];?><span></span></h6>
```

### ⚪ XSS — `include/webpushr_stats.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/webpushr_stats.php
+++ b/include/webpushr_stats.php
@@ -113 +113 @@
+					// FIX: esc_html( $status['response_array'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="col-12"><?php echo $status['response_array']['description'];?></div>
```

### 🟣 BROKEN_ACCESS_CONTROL — `push.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:webpushr_test_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax webpushr_test_notification() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `include/save_settings.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/include/save_settings.php
+++ b/include/save_settings.php
@@ -23 +23 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result 	= wp_remote_post('https://api.webpushr.com/v1/authentication/wordpress_new',$request);
```

---

```
======================================
Round Summary

Target:          webpushr-web-push-notifications
Version:         4.39.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 1
Root Cause:      echo "<input type='checkbox' " . ( ( ((! get_option( 'wpp_default_for_post' ) ||
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
