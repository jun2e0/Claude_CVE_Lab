# Vulnerability Scan Report — `wp-simple-booking-calendar` v2.0.16

- Generated: 2026-08-03 03:00:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c764cf3baef5b53cf385f842e3c2757bc38ff0bf57362cfe0f96b966d2493cb8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/abstracts/abstract-class-list-table.php:593` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -593 +593 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option %s value='%s'>%s</option>\n",
```

### 🟡 SSRF — `includes/modules/update-checker/functions-actions-update-checker.php:28` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/update-checker/functions-actions-update-checker.php
+++ b/includes/modules/update-checker/functions-actions-update-checker.php
@@ -28 +28 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( array( 'request' => 'register_website', 'serial_key' => $serial_key, 'website_url' => site_url() ), 'https://www.wpsimplebookingcalendar.com/u/' ), array( 'timeout' => 30 ) );
```

### 🟡 SSRF — `includes/modules/update-checker/functions-actions-update-checker.php:106` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/update-checker/functions-actions-update-checker.php
+++ b/includes/modules/update-checker/functions-actions-update-checker.php
@@ -106 +106 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( array( 'request' => 'deregister_website', 'serial_key' => $serial_key, 'website_url' => site_url() ), 'https://www.wpsimplebookingcalendar.com/u/' ), array( 'timeout' => 30 ) );
```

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

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/upgrader/functions-actions-ajax-upgrader.php:264` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsbc_action_ajax_migrate_finishing_up`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wpsbc_action_ajax_migrate_finishing_up() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/base/admin/calendar/functions-actions-legend-item.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/base/admin/calendar/functions-actions-legend-item.php
+++ b/includes/base/admin/calendar/functions-actions-legend-item.php
@@ -104 +104 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['calendar_id'], home_url() ) )
 	wp_redirect( add_query_arg( array( 'page' => 'wpsbc-calendars', 'subpage' => 'view-legend', 'calendar_id' => absint( $_GET['calendar_id'] ), 'wpsbc_message' => 'legend_item_insert_success' ), admin_url( 'admin.php' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/base/admin/calendar/functions-actions-legend-item.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/base/admin/calendar/functions-actions-legend-item.php
+++ b/includes/base/admin/calendar/functions-actions-legend-item.php
@@ -195 +195 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['legend_item_id'], home_url() ) )
 	wp_redirect( add_query_arg( array( 'page' => 'wpsbc-calendars', 'subpage' => 'edit-legend-item', 'legend_item_id' => absint( $_GET['legend_item_id'] ), 'calendar_id' => absint( $_GET['calendar_id'] ), 'wpsbc_message' => 'legend_item_update_success' ), admin_url( 'admin.php' ) ) );
```

### ⚫ XSS — `includes/abstracts/abstract-class-list-table.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -349 +349 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/abstracts/abstract-class-list-table.php:351` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -351 +351 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/abstracts/abstract-class-list-table.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -353 +353 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `includes/abstracts/abstract-class-list-table.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-class-list-table.php
+++ b/includes/abstracts/abstract-class-list-table.php
@@ -355 +355 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `includes/base/admin/calendar/functions-actions-ajax-calendar.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/admin/calendar/functions-actions-ajax-calendar.php
+++ b/includes/base/admin/calendar/functions-actions-ajax-calendar.php
@@ -247 +247 @@
+	// FIX: esc_html( $calendar_id )   /* or esc_attr / wp_kses_post depending on context */
 	echo add_query_arg( array( 'page' => 'wpsbc-calendars', 'subpage' => 'edit-calendar', 'calendar_id' => $calendar_id, 'year' => (int)$_POST['current_year'], 'month' => (int)$_POST['current_month'], 'wpsbc_message' => 'calendar_update_success' ), admin_url( 'admin.php' ) );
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
 				<input id="wpsbc-new-calendar-name" name="calendar_name" type="text" value="<?php echo ( ! empty( $_POST['calendar_name'] ) ? esc_attr( $_POST['calendar_name'] ) : '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-simple-booking-calendar
Version:         2.0.16
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 8
Root Cause:      printf( "<option %s value='%s'>%s</option>\n",
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
