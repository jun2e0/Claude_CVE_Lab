# Vulnerability Scan Report — `wp-google-analytics-events` v2.8.2

- Generated: 2026-08-11 04:04:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bbe19e92e8bdd38a9aa174e4493768ea183445462f0e0d8c2b44e640734c5e1f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 10 |
| 🔶 axis_review | 4 |
| 🟣 authz_review | 8 |
| 🟢 likely_true_positive_dataflow | 13 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 8 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `include/Settings.php:81` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -81 +81 @@
+      // FIX: esc_html( $active_page )   /* or esc_attr / wp_kses_post depending on context */
       class="nav-tab <?php echo $active_page == 'wp-google-analytics-events' ? 'nav-tab-active' : ''; ?>">General
```

### 🟠 XSS — `include/Settings.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -86 +86 @@
+      // FIX: esc_html( $active_page )   /* or esc_attr / wp_kses_post depending on context */
       class="nav-tab <?php echo $active_page == 'wp-google-analytics-events-click' ? 'nav-tab-active' : ''; ?>">Click
```

### 🟠 XSS — `include/Settings.php:91` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -91 +91 @@
+      // FIX: esc_html( $active_page )   /* or esc_attr / wp_kses_post depending on context */
       class="nav-tab <?php echo $active_page == 'wp-google-analytics-events-scroll' ? 'nav-tab-active' : ''; ?>">Scroll
```

### 🟠 XSS — `include/Settings.php:96` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -96 +96 @@
+      // FIX: esc_html( $active_page )   /* or esc_attr / wp_kses_post depending on context */
       class="nav-tab <?php echo $active_page == 'wp-google-analytics-events-getstarted' ? 'nav-tab-active' : ''; ?>">Getting
```

### 🟠 XSS — `include/Settings.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -101 +101 @@
+      // FIX: esc_html( $active_page )   /* or esc_attr / wp_kses_post depending on context */
       class="nav-tab <?php echo $active_page == 'wp-google-analytics-events-whatsnew' ? 'nav-tab-active' : ''; ?>">What's
```

### 🟠 XSS — `include/Settings.php:190` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -190 +190 @@
+  // FIX: esc_html( $active_page )   /* or esc_attr / wp_kses_post depending on context */
   <?php echo $active_page == 'wp-google-analytics-events' ? "</form></div>" : '';
```

### 🟠 XSS — `include/Settings.php:498` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -498 +498 @@
+// FIX: esc_html( $is_report_tab )   /* or esc_attr / wp_kses_post depending on context */
 <div class="ga-main-wrapper <?php echo $is_report_tab ? "" : "ga-main-wrapper-flex" ?>">
```

### 🟠 XSS — `include/Settings.php:510` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -510 +510 @@
+        // FIX: esc_html( $report_link )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?=$report_link?>" class="nav-tab <?php if ($is_report_tab) {echo "nav-tab-active";}?>">Reports</a>
```

### 🟠 XSS — `include/Settings.php:511` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -511 +511 @@
+        // FIX: esc_html( $settings_link )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?=$settings_link?>" class="nav-tab <?php if (!$is_report_tab) {echo "nav-tab-active";}?>">Settings</a>
```

### 🟠 XSS — `include/Settings.php:701` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -701 +701 @@
+        // FIX: esc_html( $_SERVER[ "HTTP_HOST" ] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<br /><hr /><br /><a class="button" style="margin-right: 20px;" href="http://' . $_SERVER[ "HTTP_HOST" ] . $_SERVER[ "REQUEST_URI" ] . '&download=1">Export settings</a> <a href="#" class="button btn_upload">Import settings</a>';
```

### 🟢 OPTIONS_WRITE — `ga-scroll-event.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/ga-scroll-event.php
+++ b/ga-scroll-event.php
@@ -120 +120 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('ga_events_options', $options);
```

### 🟢 OPTIONS_WRITE — `ga-scroll-event.php:240` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/ga-scroll-event.php
+++ b/ga-scroll-event.php
@@ -240 +240 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $update = update_option('ga_events_options', $update_options);
```

### 🟢 OPTIONS_WRITE — `include/EventClasses.php:72` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/include/EventClasses.php
+++ b/include/EventClasses.php
@@ -72 +72 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('ga_events_options', $plugin_options);
```

### 🟢 XSS — `include/Settings.php:564` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -564 +564 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 type='text' value="<?php echo $id; ?>" />
```

### 🟢 XSS — `include/Settings.php:574` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -574 +574 @@
+// FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id='domain' class='ga-gs-input' name='ga_events_options[domain]' type='text' value='$domain' />";
```

### 🟢 XSS — `include/Settings.php:583` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -583 +583 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id='anonymizeip' name='ga_events_options[anonymizeip]' type='checkbox' value='1' " . checked($value,
```

### 🟢 XSS — `include/Settings.php:617` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -617 +617 @@
+// FIX: esc_html( $gtm_id )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id='gtm_id' class='ga-gs-input' name='ga_events_options[gtm_id]' type='text' value='$gtm_id' />";
```

### 🟢 XSS — `include/Settings.php:627` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -627 +627 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id='download_tracking' name='ga_events_options[download_tracking]' type='checkbox' value='1'" . checked($value,
```

### 🟢 XSS — `include/Settings.php:640` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -640 +640 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id='email_link_tracking' name='ga_events_options[email_link_tracking]' type='checkbox' value='1'" . checked($value,
```

### 🟢 XSS — `include/Settings.php:654` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -654 +654 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id='advanced' name='ga_events_options[advanced]' type='checkbox' value='1' " . checked($value,
```

### 🟢 XSS — `include/Settings.php:672` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -672 +672 @@
+// FIX: esc_html( $track )   /* or esc_attr / wp_kses_post depending on context */
 echo $track ? "<div id='forcesnopperwrap'>" : "<div style='display:none;' id='forcesnopperwrap'>";
```

### 🟢 XSS — `include/Settings.php:692` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -692 +692 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id='script_debug_mode' name='ga_events_options[script_debug_mode]' type='checkbox' value='1' " . checked($value,
```

### 🟢 XSS — `include/Settings.php:709` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -709 +709 @@
+// FIX: esc_html( $advanced )   /* or esc_attr / wp_kses_post depending on context */
 echo $advanced ? '<div id="wpflow_gs_reports_section">' : '<div id="wpflow_gs_reports_section" style="display: none">';
```

### 🔵 CONTENT_DELETE — `ga-scroll-event.php:108` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ga-scroll-event.php
+++ b/ga-scroll-event.php
@@ -108 +108 @@
+                    // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
                     $post = wp_delete_post(intval($_POST[ "event_id" ]), true);
```

### 🔵 LFI — `include/Settings.php:805` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/include/Settings.php
+++ b/include/Settings.php
@@ -805 +805 @@
+        // FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
         $settings = json_decode(file_get_contents($import_file),
```

### ⚪ XSS — `templates/click-elements-input-table.php:44` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/click-elements-input-table.php
+++ b/templates/click-elements-input-table.php
@@ -44 +44 @@
+                // FIX: esc_html( $is_report_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=wp-google-analytics-events-click&report=true" class="nav-tab <?php if ($is_report_tab) { echo "nav-tab-active"; } ?>">Reports</a>
```

### ⚪ XSS — `templates/click-elements-input-table.php:45` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/click-elements-input-table.php
+++ b/templates/click-elements-input-table.php
@@ -45 +45 @@
+                // FIX: esc_html( $is_report_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=wp-google-analytics-events-click" class="nav-tab <?php if (!$is_report_tab) { echo "nav-tab-active"; } ?>">Settings</a>
```

### ⚪ XSS — `templates/scroll-elements-input-table.php:46` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/scroll-elements-input-table.php
+++ b/templates/scroll-elements-input-table.php
@@ -46 +46 @@
+            // FIX: esc_html( $is_report_tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=wp-google-analytics-events-scroll&report=true" class="nav-tab <?php if ($is_report_tab) { echo "nav-tab-active"; } ?>">Reports</a>
```

### ⚪ XSS — `templates/scroll-elements-input-table.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/scroll-elements-input-table.php
+++ b/templates/scroll-elements-input-table.php
@@ -47 +47 @@
+            // FIX: esc_html( $is_report_tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=wp-google-analytics-events-scroll" class="nav-tab <?php if (!$is_report_tab) { echo "nav-tab-active"; } ?>">Settings</a>
```

### 🟣 BROKEN_ACCESS_CONTROL — `ga-scroll-event.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpflow_add_event`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpflow_event_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ga-scroll-event.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpflow_edit_event`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpflow_event_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ga-scroll-event.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpflow_delete_event`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpflow_event_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ga-scroll-event.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpflow_delete_event`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpflow_event_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ga-scroll-event.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpflow_save_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpflow_event_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ga-scroll-event.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpflow_ga_disconnect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpflow_ga_disconnect_event_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ga-scroll-event.php:228` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpflow_save_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpflow_event_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ga-scroll-event.php:229` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpflow_ga_disconnect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpflow_ga_disconnect_event_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/click-elements-input-table.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/click-elements-input-table.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/scroll-elements-input-table.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/scroll-elements-input-table.php:47` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-google-analytics-events
Version:         2.8.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      41  FalsePositives(x-verified): 0
Root Cause:      class="nav-tab <?php echo $active_page == 'wp-google-analytics-events' ? 'nav-ta
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
