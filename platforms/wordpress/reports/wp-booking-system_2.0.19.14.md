# Vulnerability Scan Report — `wp-booking-system` v2.0.19.14

- Generated: 2026-07-24 04:18:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `59eab0ce932b4fc381f6a466781f1d388e42f348e8f4c6e4cd42a0912e505035`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/base/admin/backup/functions-actions-backup.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/base/admin/backup/functions-actions-backup.php
+++ b/includes/base/admin/backup/functions-actions-backup.php
@@ -91 +91 @@
+	// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 	$file_contents = json_decode( file_get_contents( $_FILES['import_file']['tmp_name'] ), true );
```

### 🔵 OPEN_REDIRECT — `includes/base/admin/booking/functions-actions-booking.php:115` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/base/admin/booking/functions-actions-booking.php
+++ b/includes/base/admin/booking/functions-actions-booking.php
@@ -115 +115 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $calendar_id, home_url() ) )
     wp_redirect(add_query_arg(array('page' => 'wpbs-calendars', 'subpage' => 'edit-calendar', 'calendar_id' => $calendar_id, 'wpbs_message' => 'booking_permanently_delete_success'), admin_url('admin.php')));
```

### 🔵 XSS — `includes/base/form/functions-ajax.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/base/form/functions-ajax.php
+++ b/includes/base/form/functions-ajax.php
@@ -60 +60 @@
+            // FIX: esc_html( $payment_confirmation )   /* or esc_attr / wp_kses_post depending on context */
             echo $payment_confirmation;
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/upgrader/functions-actions-ajax-upgrader.php:780` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbs_action_ajax_migrate_general_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wpbs_action_ajax_migrate_general_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/upgrader/functions-actions-ajax-upgrader.php:801` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbs_action_ajax_migrate_finishing_up`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wpbs_action_ajax_migrate_finishing_up() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/abstracts/abstract-class-list-table.php:348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -348 +348 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/abstracts/abstract-class-list-table.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -350 +350 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/abstracts/abstract-class-list-table.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -352 +352 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `includes/abstracts/abstract-class-list-table.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -354 +354 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `includes/base/admin/calendar/functions-actions-ajax-calendar.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/admin/calendar/functions-actions-ajax-calendar.php
+++ b/includes/base/admin/calendar/functions-actions-ajax-calendar.php
@@ -251 +251 @@
+    // FIX: esc_html( $calendar_id )   /* or esc_attr / wp_kses_post depending on context */
     echo add_query_arg(array('page' => 'wpbs-calendars', 'subpage' => 'edit-calendar', 'calendar_id' => $calendar_id, 'year' => (int) $_POST['current_year'], 'month' => (int) $_POST['current_month'], 'wpbs_message' => 'calendar_update_success'), admin_url('admin.php'));
```

### ⚫ XSS — `includes/base/admin/calendar/views/view-add-calendar.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/admin/calendar/views/view-add-calendar.php
+++ b/includes/base/admin/calendar/views/view-add-calendar.php
@@ -33 +33 @@
+				// FIX: esc_html( $_POST['calendar_name'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input id="wpbs-new-calendar-name" name="calendar_name" type="text" value="<?php echo ( ! empty( $_POST['calendar_name'] ) ? esc_attr( $_POST['calendar_name'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/base/admin/form/views/view-add-form.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/admin/form/views/view-add-form.php
+++ b/includes/base/admin/form/views/view-add-form.php
@@ -30 +30 @@
+				// FIX: esc_html( $_POST['form_name'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input id="wpbs-new-form-name" name="form_name" type="text" value="<?php echo ( ! empty( $_POST['form_name'] ) ? esc_attr( $_POST['form_name'] ) : '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-booking-system
Version:         2.0.19.14
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 7
Root Cause:      $file_contents = json_decode( file_get_contents( $_FILES['import_file']['tmp_nam
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
