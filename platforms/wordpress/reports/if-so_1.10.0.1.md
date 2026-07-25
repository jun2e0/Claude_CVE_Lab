# Vulnerability Scan Report — `if-so` v1.10.0.1

- Generated: 2026-07-25 05:57:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ed1eddcee3fa58d537b7fa18a8f45ed6c26b74551f0200586a552292499cbffa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔵 inconclusive_authgated | 5 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-if-so-settings.php:160` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/class-if-so-settings.php
+++ b/admin/class-if-so-settings.php
@@ -160 +160 @@
+						// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 						<p><?php echo $message; ?></p>
```

### 🟠 LFI — `public/services/analytics-service/analytics-ajax-handler.class.php:147` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/public/services/analytics-service/analytics-ajax-handler.class.php
+++ b/public/services/analytics-service/analytics-ajax-handler.class.php
@@ -147 +147 @@
+        // FIX: use an allowlist; validate_file($tf['type']) and restrict to a known base dir
         if($tf['type']==='include' && in_array($tid,$tf['triggers']))
```

### 🟠 LFI — `services/trigger-port-service/trigger-import-service.class.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/services/trigger-port-service/trigger-import-service.class.php
+++ b/services/trigger-port-service/trigger-import-service.class.php
@@ -50 +50 @@
+            // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
             $file = file_get_contents($_FILES['triggerToImport']['tmp_name']);
```

### 🔵 XSS — `admin/partials/ifso_trigger_scan_page_display.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_trigger_scan_page_display.php
+++ b/admin/partials/ifso_trigger_scan_page_display.php
@@ -105 +105 @@
+        // FIX: esc_html( $postid )   /* or esc_attr / wp_kses_post depending on context */
         Trigger ID : <?php echo is_numeric($postid) ?  $postid : 'ALL'; ?>
```

### 🔵 XSS — `admin/partials/ifso_trigger_scan_page_display.php:121` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_trigger_scan_page_display.php
+++ b/admin/partials/ifso_trigger_scan_page_display.php
@@ -121 +121 @@
+// FIX: esc_html( $postid )   /* or esc_attr / wp_kses_post depending on context */
 <?php } if($postid!==null){?><p><a href="<?php echo $scan_all_triggers; ?>">Look for pages containing any if-so trigger shortcode</a></p><?php } ?>
```

### 🔵 XSS — `admin/services/interface-modifier-service/interface-mod.class.php:371` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/services/interface-modifier-service/interface-mod.class.php
+++ b/admin/services/interface-modifier-service/interface-mod.class.php
@@ -371 +371 @@
+            // FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
             echo do_shortcode(stripslashes($content));
```

### 🔵 XSS — `public/services/analytics-service/analytics-ajax-handler.class.php:47` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/services/analytics-service/analytics-ajax-handler.class.php
+++ b/public/services/analytics-service/analytics-ajax-handler.class.php
@@ -47 +47 @@
+                            // FIX: esc_html( $_REQUEST['rdrback'] )   /* or esc_attr / wp_kses_post depending on context */
                             if(!empty($_REQUEST['rdrback'])){wp_redirect(wp_get_referer());die();}
```

### 🔵 OPEN_REDIRECT — `services/license-service/license-service.class.php:183` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/services/license-service/license-service.class.php
+++ b/services/license-service/license-service.class.php
@@ -183 +183 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $exploded_uri, home_url() ) )
             wp_redirect(implode('&', $exploded_uri));
```

### ⚪ LFI — `admin/partials/ifso_analytics_page_display.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_analytics_page_display.php
+++ b/admin/partials/ifso_analytics_page_display.php
@@ -14 +14 @@
+// FIX: use an allowlist; validate_file($_REQUEST['recurrence_views']) and restrict to a known base dir
 if(!empty($_REQUEST['recurrence_views'])) $persistent_controls['recurrence_views'] = ($_REQUEST['recurrence_views']==='include');
```

### ⚪ HEADER_INJECTION — `admin/partials/ifso_analytics_page_display.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_analytics_page_display.php
+++ b/admin/partials/ifso_analytics_page_display.php
@@ -15 +15 @@
+// FIX: strip CR/LF and sanitize before header( $persistent_controls )
 if(!empty($persistent_controls)) setcookie($persistent_controls_cookie_name, json_encode($persistent_controls),0,'/');
```

### ⚪ XSS — `admin/partials/ifso_analytics_page_display.php:126` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_analytics_page_display.php
+++ b/admin/partials/ifso_analytics_page_display.php
@@ -126 +126 @@
+    // FIX: esc_html( $report_type )   /* or esc_attr / wp_kses_post depending on context */
     <h2 class="analytics_report_title"><?php echo $report_type==='conversions' ? 'Conversion' : 'Trigger' ?> Report</h2>
```

### ⚪ XSS — `admin/partials/ifso_analytics_page_display.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_analytics_page_display.php
+++ b/admin/partials/ifso_analytics_page_display.php
@@ -129 +129 @@
+        // FIX: esc_html( $switch_report_type_url )   /* or esc_attr / wp_kses_post depending on context */
         <input type="radio" onchange="location.href='<?php echo $switch_report_type_url;?>'" name="report_type_switch"<?php if($report_type==='conversions')echo 'checked';?>>
```

### ⚪ XSS — `admin/partials/ifso_analytics_page_display.php:131` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_analytics_page_display.php
+++ b/admin/partials/ifso_analytics_page_display.php
@@ -131 +131 @@
+        // FIX: esc_html( $switch_report_type_url )   /* or esc_attr / wp_kses_post depending on context */
         <input type="radio" onchange="location.href='<?php echo $switch_report_type_url;?>'" name="report_type_switch"<?php if($report_type!=='conversions')echo 'checked';?>>
```

### ⚪ XSS — `admin/partials/ifso_analytics_page_display.php:298` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_analytics_page_display.php
+++ b/admin/partials/ifso_analytics_page_display.php
@@ -298 +298 @@
+                // FIX: esc_html( $specific_trigger_mode )   /* or esc_attr / wp_kses_post depending on context */
                 if($specific_trigger_mode) echo "<a class='to-all-triggers-btn button button-secondary' href='{$switch_report_type_url}'>View All Triggers Report</a>";
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/ifso_trigger_scan_page_display.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_trigger_scan_page_display.php
+++ b/admin/partials/ifso_trigger_scan_page_display.php
@@ -109 +109 @@
+// FIX: esc_html( $posts['triggers'] )   /* or esc_attr / wp_kses_post depending on context */
 <p class="ifso-scan-table-subheading">Trigger occurrences were found in <?php echo count($posts['triggers']); ?> post<?php echo (count($posts['triggers'])===1) ? '' : 's';?></p>
```

### ⚫ XSS — `admin/partials/ifso_trigger_scan_page_display.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_trigger_scan_page_display.php
+++ b/admin/partials/ifso_trigger_scan_page_display.php
@@ -116 +116 @@
+// FIX: esc_html( $posts['conversions'] )   /* or esc_attr / wp_kses_post depending on context */
 <p class="ifso-scan-table-subheading">Conversion shortcode associated with this trigger were found in <?php echo count($posts['conversions']); ?> post<?php echo (count($posts['conversions'])===1) ? '' : 's';?></p>
```

### ⚫ OPEN_REDIRECT — `public/services/analytics-service/analytics-ajax-handler.class.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/services/analytics-service/analytics-ajax-handler.class.php
+++ b/public/services/analytics-service/analytics-ajax-handler.class.php
@@ -47 +47 @@
+                            // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['rdrback'], home_url() ) )
                             if(!empty($_REQUEST['rdrback'])){wp_redirect(wp_get_referer());die();}
```

### ⚫ XSS — `admin/partials/ifso_license_page_display.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_license_page_display.php
+++ b/admin/partials/ifso_license_page_display.php
@@ -95 +95 @@
+                // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="clear-license-link" style="margin-top:10px;float: right;" title="Click here if you are having trouble deactivating your license or if you want to purge the license data from the system completely." href="<?php echo esc_url($_SERVER['REQUEST_URI'] . '&edd_ifso_license_clear=true&edd_ifso_nonce=' . wp_create_nonce( "edd_ifso_nonce" ));?>"><?php _e('Clear License','if-so'); ?></a>
```

### ⚫ XSS — `admin/partials/ifso_license_page_display.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ifso_license_page_display.php
+++ b/admin/partials/ifso_license_page_display.php
@@ -163 +163 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <a class="clear-license-link" style="margin-top:10px;float: right;" title="Click here if you are having trouble deactivating your Geo license or if you want to purge the license data from the system completely." href="<?php echo esc_url($_SERVER['REQUEST_URI'] . '&edd_ifso_geo_license_clear=true&edd_ifso_nonce=' . wp_create_nonce( "edd_ifso_nonce" ));?>"><?php _e('Clear Geo License','if-so'); ?></a>
```

### ⚫ XSS — `rest/ifso_activate.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/rest/ifso_activate.php
+++ b/rest/ifso_activate.php
@@ -7 +7 @@
+		// FIX: esc_html( $sessions )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode(array('sessions' => $sessions));
```

### ⚫ XSS — `rest/ifso_update_sessions.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/rest/ifso_update_sessions.php
+++ b/rest/ifso_update_sessions.php
@@ -7 +7 @@
+		// FIX: esc_html( $sessions )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode(array('sessions' => $sessions));
```

### ⚫ XSS — `services/trigger-port-service/trigger-import-service.class.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/services/trigger-port-service/trigger-import-service.class.php
+++ b/services/trigger-port-service/trigger-import-service.class.php
@@ -95 +95 @@
+            // FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
             <form id="rdrform" action="<?php echo esc_url($_SERVER['HTTP_REFERER']); ?>" method="POST">
```

---

```
======================================
Round Summary

Target:          if-so
Version:         1.10.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 8
Root Cause:      <p><?php echo $message; ?></p>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
