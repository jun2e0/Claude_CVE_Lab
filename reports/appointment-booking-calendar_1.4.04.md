# Vulnerability Scan Report — `appointment-booking-calendar` v1.4.04

- Generated: 2026-07-17 05:11:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `07be6195d3ce7c895acfc04088476f633b589a094ee56aa5207d9e41145fb0e7`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 11 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 37 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `inc/cpabc_apps_go.inc.php:819` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -819 +819 @@
+        // FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
         $data = unserialize($item->buffered_date);
```

### 🟡 SSRF — `inc/cp-feedback.php:65` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cp-feedback.php
+++ b/inc/cp-feedback.php
@@ -65 +65 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 DESERIALIZE — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:60` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -60 +60 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($itemdetails->buffered_date);
```

### 🟡 DESERIALIZE — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:85` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -85 +85 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($app_source->buffered_date);
```

### 🟡 SQLI — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:153` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -153 +153 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $events )   /* never interpolate raw */
 $events = $wpdb->get_results( "SELECT ".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME.".*,".CPABC_APPOINTMENTS_TABLE_NAME.".buffered_date,".CPABC_APPOINTMENTS_TABLE_NAME.".time FROM ".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME." LEFT JOIN  ".CPABC_APPOINTMENTS_TABLE_NAME." ON  ".CPABC_APPOINTMENTS_TABLE_NAME.".id=".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME.".reference WHERE appointment_calendar_id=".intval(CP_CALENDAR_ID).$cond." ORDER BY ".$orderby." " );
```

### 🟡 DESERIALIZE — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:354` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -354 +354 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($events[$i]->buffered_date);
```

### 🟡 SQLI — `inc/cpabc_appointments_admin_int_calendar_list.inc.php:49` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_calendar_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_calendar_list.inc.php
@@ -49 +49 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("ALTER TABLE {$tab} CHANGE {$name} {$name} {$type} COLLATE `{$target_charset}`");
```

### 🟡 DESERIALIZE — `inc/cpabc_appointments_admin_int_edit_booking.inc.php:39` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_edit_booking.inc.php
+++ b/inc/cpabc_appointments_admin_int_edit_booking.inc.php
@@ -39 +39 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($org_booking[0]->buffered_date);
```

### 🟡 DESERIALIZE — `inc/cpabc_apps_go.inc.php:436` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -436 +436 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($myrows[0]->buffered_date);
```

### 🟡 XSS — `inc/cpabc_apps_go.inc.php:1045` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -1045 +1045 @@
+// FIX: esc_html( $row[CPABC_TDEAPP_DATA_TITLE] )   /* or esc_attr / wp_kses_post depending on context */
 echo $row[CPABC_TDEAPP_DATA_TITLE]."\n";
```

### 🟡 XSS — `inc/cpabc_apps_go.inc.php:1046` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -1046 +1046 @@
+// FIX: esc_html( $row[CPABC_TDEAPP_DATA_DESCRIPTION] )   /* or esc_attr / wp_kses_post depending on context */
 echo $row[CPABC_TDEAPP_DATA_DESCRIPTION]."\n*-*\n";
```

### 🟡 XSS — `inc/cpabc_apps_on.inc.php:754` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_on.inc.php
+++ b/inc/cpabc_apps_on.inc.php
@@ -754 +754 @@
+// FIX: esc_html( $event )   /* or esc_attr / wp_kses_post depending on context */
 echo "UID:uid".$event->id."@".$_SERVER["SERVER_NAME"]."\n";
```

### ⚪ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:255` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -255 +255 @@
+        // FIX: esc_html( $_GET["cstatus"] )   /* or esc_attr / wp_kses_post depending on context */
         <option value="approved" <?php if (!empty($_GET["cstatus"]) && $_GET["cstatus"] == 'approved') echo ' selected '; ?>>active</option>
```

### ⚪ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:256` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -256 +256 @@
+        // FIX: esc_html( $_GET["cstatus"] )   /* or esc_attr / wp_kses_post depending on context */
         <option value="cancelled" <?php if (!empty($_GET["cstatus"]) && $_GET["cstatus"] == 'cancelled') echo ' selected '; ?>>cancelled</option>
```

### ⚪ LFI — `inc/cpabc_apps_go.inc.php:365` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -365 +365 @@
+    // FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
     $raw_post_data = file_get_contents('php://input');
```

### ⚪ XSS — `inc/cpabc_scheduler.inc.php:100` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_scheduler.inc.php
+++ b/inc/cpabc_scheduler.inc.php
@@ -100 +100 @@
-  if (isset($_GET["fl_builder"]) ) echo '<div style="border:1px dotted black;background-color:#ffffbb;padding:7px;">NOTE: <strong>The Appointment Calendar will be rendered here</strong>. Calendar is disabled while this visual editor is in use. Will appear again after closing edition.</div>';  
+  // FIX: esc_html( $_GET["fl_builder"] )   /* or esc_attr / wp_kses_post depending on context */
+  if (isset($_GET["fl_builder"]) ) echo '<div style="border:1px dotted black;background-color:#ffffbb;padding:7px;">NOTE: <strong>The Appointment Calendar will be rendered here</strong>. Calendar is disabled while this visual editor is in use. Will appear again after closing edition.</div>';
```

## Cross-verified false positives

### ⚫ SQLI — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -40 +40 @@
-        $wpdb->query( $wpdb->prepare('DELETE FROM `'.CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME.'` WHERE id=%d', $_GET['c'.$i])  );       
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+        $wpdb->query( $wpdb->prepare('DELETE FROM `'.CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME.'` WHERE id=%d', $_GET['c'.$i])  );
```

### ⚫ SQLI — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -46 +46 @@
-    $wpdb->query( $wpdb->prepare('DELETE FROM `'.CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME.'` WHERE id=%d', $_GET['ld']) );       
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( $wpdb->prepare('DELETE FROM `'.CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME.'` WHERE id=%d', $_GET['ld']) );
```

### ⚫ SQLI — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -58 +58 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $item )   /* never interpolate raw */
     $item = $wpdb->get_row("SELECT * FROM ".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME." WHERE id=".intval($_GET['paid']));
```

### ⚫ SQLI — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -79 +79 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query("UPDATE `".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME."` SET who_cancelled='".esc_sql($current_user->ID)."',is_cancelled='1',cancelled_reason='".esc_sql($_GET["reason"])."' WHERE id=".intval($cancelc));
```

### ⚫ SQLI — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -105 +105 @@
-    $wpdb->query("UPDATE `".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME."` SET who_edited='".esc_sql($current_user->ID)."',is_cancelled='0' WHERE id=".intval($_GET['nocancel']));           
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query("UPDATE `".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME."` SET who_edited='".esc_sql($current_user->ID)."',is_cancelled='0' WHERE id=".intval($_GET['nocancel']));
```

### ⚫ SQLI — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -111 +111 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $events )   /* never interpolate raw */
     $events = $wpdb->get_results( "SELECT * FROM ".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME." WHERE id=".intval($_GET['resend']) );
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -172 +172 @@
+        // FIX: esc_html( $nonce_un )   /* or esc_attr / wp_kses_post depending on context */
         document.location = 'admin.php?page=cpabc_appointments.php&rsave=<?php echo esc_attr($nonce_un); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&ld='+id+'&r='+Math.random();
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -179 +179 @@
+        // FIX: esc_html( $nonce_un )   /* or esc_attr / wp_kses_post depending on context */
         document.location = 'admin.php?page=cpabc_appointments.php&rsave=<?php echo esc_attr($nonce_un); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&del=all&r='+Math.random();
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -186 +186 @@
+        // FIX: esc_html( $nonce_un )   /* or esc_attr / wp_kses_post depending on context */
         document.location = 'admin.php?page=cpabc_appointments.php&rsave=<?php echo esc_attr($nonce_un); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&paid='+id+'&paidac='+ac+'&r='+Math.random();
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -197 +197 @@
+        // FIX: esc_html( $nonce_un )   /* or esc_attr / wp_kses_post depending on context */
         document.location = 'admin.php?page=cpabc_appointments.php&rsave=<?php echo esc_attr($nonce_un); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&nocancel='+id+'&r='+Math.random();
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -204 +204 @@
+        // FIX: esc_html( $nonce_un )   /* or esc_attr / wp_kses_post depending on context */
         document.location = 'admin.php?page=cpabc_appointments.php&rsave=<?php echo esc_attr($nonce_un); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&resend='+id+'&r='+Math.random();
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -212 +212 @@
+                // FIX: esc_html( $nonce_un )   /* or esc_attr / wp_kses_post depending on context */
                 document.location = 'admin.php?page=cpabc_appointments.php&rsave=<?php echo esc_attr($nonce_un); ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&cancel='+id+'&reason='+reason;
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_bookings_list.inc.php:307` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_bookings_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_bookings_list.inc.php
@@ -307 +307 @@
+ // FIX: esc_html( $_GET["cal"] )   /* or esc_attr / wp_kses_post depending on context */
  <input type="hidden" name="cal" value="<?php echo intval($_GET["cal"]); ?>" />
```

### ⚫ SQLI — `inc/cpabc_appointments_admin_int_calendar_list.inc.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_calendar_list.inc.php
+++ b/inc/cpabc_appointments_admin_int_calendar_list.inc.php
@@ -19 +19 @@
-        $wpdb->query( $wpdb->prepare( 'UPDATE `'.CPABC_APPOINTMENTS_CONFIG_TABLE_NAME.'` SET conwer=%d,`'.CPABC_TDEAPP_CONFIG_USER.'`=%s WHERE `'.CPABC_TDEAPP_CONFIG_ID.'`=%d', intval($_GET["owner"]), sanitize_text_field($_GET["name"]), intval($_GET['u']) ) );           
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+        $wpdb->query( $wpdb->prepare( 'UPDATE `'.CPABC_APPOINTMENTS_CONFIG_TABLE_NAME.'` SET conwer=%d,`'.CPABC_TDEAPP_CONFIG_USER.'`=%s WHERE `'.CPABC_TDEAPP_CONFIG_ID.'`=%d', intval($_GET["owner"]), sanitize_text_field($_GET["name"]), intval($_GET['u']) ) );
```

### ⚫ SQLI — `inc/cpabc_appointments_admin_int_edit_booking.inc.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_edit_booking.inc.php
+++ b/inc/cpabc_appointments_admin_int_edit_booking.inc.php
@@ -31 +31 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $event )   /* never interpolate raw */
     $event = $wpdb->get_results( "SELECT * FROM ".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME." WHERE id=".intval($_GET["edit"]) );
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_edit_booking.inc.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_edit_booking.inc.php
+++ b/inc/cpabc_appointments_admin_int_edit_booking.inc.php
@@ -120 +120 @@
+       // FIX: esc_html( $_GET["cal"] )   /* or esc_attr / wp_kses_post depending on context */
        echo '<script type="text/javascript">  document.location = "admin.php?page=cpabc_appointments&cal='.intval($_GET["cal"]).'&list=1&message=Item updated&r="+Math.random();</script>';
```

### ⚫ XSS — `inc/cpabc_appointments_admin_int_edit_booking.inc.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_appointments_admin_int_edit_booking.inc.php
+++ b/inc/cpabc_appointments_admin_int_edit_booking.inc.php
@@ -234 +234 @@
+     // FIX: esc_html( $_GET["cal"] )   /* or esc_attr / wp_kses_post depending on context */
      document.location = 'admin.php?page=cpabc_appointments&cal=<?php echo intval($_GET["cal"]); ?>&list=1&r='+Math.random();
```

### ⚫ XSS — `inc/cpabc_apps_go.inc.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -67 +67 @@
+                // FIX: esc_html( $date )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span style="color:#DD0000;">Error! Invalid date format!. Calculated min date for today: '.esc_html($date).'</span>';
```

### ⚫ XSS — `inc/cpabc_apps_go.inc.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -69 +69 @@
+                // FIX: esc_html( $date )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span style="color:#008800;">Calculated min date for today: '.esc_html($date).'</span>';
```

### ⚫ XSS — `inc/cpabc_apps_go.inc.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -82 +82 @@
+                // FIX: esc_html( $date )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span style="color:#DD0000;">Error! Invalid date format!. Calculated max date for today: '.esc_html($date).'</span>';
```

### ⚫ XSS — `inc/cpabc_apps_go.inc.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -85 +85 @@
-                echo '<span style="color:#008800;">Calculated max date for today: '.esc_html($date).'</span>';                
+                // FIX: esc_html( $date )   /* or esc_attr / wp_kses_post depending on context */
+                echo '<span style="color:#008800;">Calculated max date for today: '.esc_html($date).'</span>';
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -428 +428 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
     $myrows = $wpdb->get_results( "SELECT * FROM ".CPABC_TDEAPP_CALENDAR_DATA_TABLE." WHERE reference='".intval($itemnumber[0])."'" );
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:435` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -435 +435 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
     $myrows = $wpdb->get_results( "SELECT * FROM ".CPABC_APPOINTMENTS_TABLE_NAME." WHERE id=".intval($itemnumber[0]) );
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:438` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -438 +438 @@
-    $wpdb->query( "UPDATE ".CPABC_APPOINTMENTS_TABLE_NAME." SET buffered_date='".esc_sql(serialize($params))."' WHERE id=".intval($itemnumber[0]) );  
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( "UPDATE ".CPABC_APPOINTMENTS_TABLE_NAME." SET buffered_date='".esc_sql(serialize($params))."' WHERE id=".intval($itemnumber[0]) );
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -456 +456 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query( "DELETE FROM ".CPABC_TDEAPP_CALENDAR_DATA_TABLE." WHERE id=".intval($itemnumber) );
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -474 +474 @@
+   // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
    $myrows = $wpdb->get_results( "SELECT * FROM ".CPABC_APPOINTMENTS_TABLE_NAME." WHERE id=".intval($itemnumber[0]) );
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:505` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -505 +505 @@
+       // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
        $myrows = $wpdb->get_results( "SELECT * FROM ".CPABC_APPOINTMENTS_TABLE_NAME." WHERE id=".intval($itemnumber[$n]) );
```

### ⚫ XSS — `inc/cpabc_apps_go.inc.php:1040` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -1040 +1040 @@
+            // FIX: esc_html( $d1[0] )   /* or esc_attr / wp_kses_post depending on context */
             echo intval($d1[0]).",".intval($d1[1]).",".intval($d1[2])."\n";
```

### ⚫ XSS — `inc/cpabc_apps_go.inc.php:1041` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -1041 +1041 @@
+            // FIX: esc_html( $d2[0] )   /* or esc_attr / wp_kses_post depending on context */
             echo intval($d2[0]).":".esc_html($d2[1])."\n";
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:1110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -1110 +1110 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query("update  ".CPABC_TDEAPP_CONFIG." set specialDates='".esc_sql(sanitize_text_field($_POST["specialDates"]))."',".CPABC_TDEAPP_CONFIG_WORKINGDATES."='".esc_sql(sanitize_text_field($_POST["workingDates"]))."',".CPABC_TDEAPP_CONFIG_RESTRICTEDDATES."='".esc_sql(sanitize_text_field($_POST["restrictedDates"]))."',".CPABC_TDEAPP_CONFIG_TIMEWORKINGDATES0."='".esc_sql(sanitize_text_field($_POST["timeWorkingDates0"]))."',".CPABC_TDEAPP_CONFIG_TIMEWORKINGDATES1."='".esc_sql(sanitize_text_field($_POST["timeWorkingDates1"]))."',".CPABC_TDEAPP_CONFIG_TIMEWORKINGDATES2."='".esc_sql(sanitize_text_field($_POST["timeWorkingDates2"]))."',".CPABC_TDEAPP_CONFIG_TIMEWORKINGDATES3."='".esc_sql(sanitize_text_field($_POST["timeWorkingDates3"]))."',".CPABC_TDEAPP_CONFIG_TIMEWORKINGDATES4."='".esc_sql(sanitize_text_field($_POST["timeWorkingDates4"]))."',".CPABC_TDEAPP_CONFIG_TIMEWORKINGDATES5."='".esc_sql(sanitize_text_field($_POST["timeWorkingDates5"]))."',".CPABC_TDEAPP_CONFIG_TIMEWORKINGDATES6."='".esc_sql(sanitize_text_field($_POST["timeWorkingDates6"]))."'  where ".CPABC_TDEAPP_CONFIG_ID."=".$calid);
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:1134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -1134 +1134 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query("delete from ".CPABC_TDEAPP_CALENDAR_DATA_TABLE." where ".CPABC_TDEAPP_DATA_IDCALENDAR."=".intval($calid)." and ".CPABC_TDEAPP_DATA_ID."=".intval($_POST["sqlId"]));
```

### ⚫ SQLI — `inc/cpabc_apps_go.inc.php:1150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_go.inc.php
+++ b/inc/cpabc_apps_go.inc.php
@@ -1150 +1150 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query("update  ".CPABC_TDEAPP_CALENDAR_DATA_TABLE." set ".CPABC_TDEAPP_DATA_DATETIME."='".esc_sql($datetime)."',quantity='".esc_sql($capacity)."',".CPABC_TDEAPP_DATA_TITLE."='".esc_sql($title)."',".CPABC_TDEAPP_DATA_DESCRIPTION."='".esc_sql($description)."'  where ".CPABC_TDEAPP_DATA_IDCALENDAR."=".intval($calid)." and ".CPABC_TDEAPP_DATA_ID."=".intval($_POST["sqlId"]));
```

### ⚫ XSS — `inc/cpabc_apps_on.inc.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_on.inc.php
+++ b/inc/cpabc_apps_on.inc.php
@@ -456 +456 @@
+        // FIX: esc_html( $_GET["fl_builder"] )   /* or esc_attr / wp_kses_post depending on context */
         <?php if (!isset($_GET["fl_builder"])) { ?>initAppCalendar("cal"+cpabc_current_calendar_item,<?php echo esc_js(is_admin()?'3':cpabc_get_option('calendar_pages', CPABC_APPOINTMENTS_DEFAULT_CALENDAR_PAGES)); ?>,2,"<?php echo esc_js(cpabc_auto_language(cpabc_get_option('calendar_language', CPABC_APPOINTMENTS_DEFAULT_CALENDAR_LANGUAGE))); ?>",{m1:"<?php _e('Please select the appointment time.','appointment-booking-calendar'); ?>"});<?php } ?>
```

### ⚫ SQLI — `inc/cpabc_apps_on.inc.php:747` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_apps_on.inc.php
+++ b/inc/cpabc_apps_on.inc.php
@@ -747 +747 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $events )   /* never interpolate raw */
     $events = $wpdb->get_results( "SELECT * FROM ".CPABC_APPOINTMENTS_CALENDARS_TABLE_NAME." WHERE appointment_calendar_id=".intval($_GET["id"])." ORDER BY datatime ASC" );
```

### ⚫ XSS — `inc/cpabc_publish_wizzard.inc.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_publish_wizzard.inc.php
+++ b/inc/cpabc_publish_wizzard.inc.php
@@ -65 +65 @@
+        // FIX: esc_html( $_POST["cpabc_publish_id"] )   /* or esc_attr / wp_kses_post depending on context */
         <button class="button button-primary cpmvcontainer" type="button" id="nextBtn" onclick="window.open('?page=cpabc_appointments.php&cal=<?php echo intval($_POST["cpabc_publish_id"]); ?>');">Edit the booking form settings</button>
```

### ⚫ XSS — `inc/cpabc_publish_wizzard.inc.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_publish_wizzard.inc.php
+++ b/inc/cpabc_publish_wizzard.inc.php
@@ -85 +85 @@
+      // FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
       echo '<option value="'.intval($item->id).'"'.($item->id==$_GET["cal"]?' selected':'').'>'.esc_html($item->uname).'</option>';
```

### ⚫ XSS — `inc/cpabc_publish_wizzard.inc.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpabc_publish_wizzard.inc.php
+++ b/inc/cpabc_publish_wizzard.inc.php
@@ -115 +115 @@
+                         // FIX: esc_html( $_GET["cal"] )   /* or esc_attr / wp_kses_post depending on context */
                          [CPABC_APPOINTMENT_CALENDAR calendar="<?php echo (isset ($_GET["cal"]) ? intval($_GET["cal"]) : ''); ?>"]
```

---

```
======================================
Round Summary

Target:          appointment-booking-calendar
Version:         1.4.04
Finding:         deserialize via unserialize
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 37
Root Cause:      $data = unserialize($item->buffered_date);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
