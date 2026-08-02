# Vulnerability Scan Report — `video-conferencing-with-zoom-api` v4.6.8

- Generated: 2026-08-02 07:17:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a642fe1dcb3a0c9020e53a3b75aa3c2db19f00a129ef133572230b36c060c31`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 10 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/Shortcodes/Recordings.php:153` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Shortcodes/Recordings.php
+++ b/includes/Shortcodes/Recordings.php
@@ -153 +153 @@
+// FIX: esc_html( $recordings )   /* or esc_attr / wp_kses_post depending on context */
 echo $recordings->message;
```

### 🟡 XSS — `includes/admin/class-zvc-admin-recordings.php:63` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-zvc-admin-recordings.php
+++ b/includes/admin/class-zvc-admin-recordings.php
@@ -63 +63 @@
+// FIX: esc_html( $recordings )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' . $recordings->message . '</p>';
```

### 🟡 XSS — `includes/views/live/tpl-edit-meeting.php:27` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-edit-meeting.php
+++ b/includes/views/live/tpl-edit-meeting.php
@@ -27 +27 @@
+// FIX: esc_html( $meeting_info )   /* or esc_attr / wp_kses_post depending on context */
 <a href="edit.php?post_type=zoom-meetings&page=zoom-video-conferencing&host_id=<?php echo $meeting_info->host_id; ?>"><?php _e( 'Back to List', 'video-conferencing-with-zoom-api' ); ?></a>
```

### 🟡 XSS — `includes/views/live/tpl-edit-meeting.php:77` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-edit-meeting.php
+++ b/includes/views/live/tpl-edit-meeting.php
@@ -77 +77 @@
+// FIX: esc_html( $date )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="start_date" id="datetimepicker" data-existingdate="<?php echo $date->format( 'Y-m-d H:i:s' ); ?>" required class="regular-text">
```

### 🟡 XSS — `includes/views/live/tpl-list-meetings.php:82` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-list-meetings.php
+++ b/includes/views/live/tpl-list-meetings.php
@@ -82 +82 @@
+// FIX: esc_html( $meeting )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo $meeting->id; ?></td>
```

### 🟡 XSS — `includes/views/live/tpl-list-meetings.php:88` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-list-meetings.php
+++ b/includes/views/live/tpl-list-meetings.php
@@ -88 +88 @@
+// FIX: esc_html( $meeting )   /* or esc_attr / wp_kses_post depending on context */
 <a href="edit.php?post_type=zoom-meetings&page=zoom-video-conferencing-add-meeting&edit=<?php echo $meeting->id; ?>&host_id=<?php echo $meeting->host_id; ?>"><?php echo $meeting->topic; ?></a>
```

### 🟡 XSS — `includes/views/live/tpl-list-meetings.php:95` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-list-meetings.php
+++ b/includes/views/live/tpl-list-meetings.php
@@ -95 +95 @@
+// FIX: esc_html( $meeting )   /* or esc_attr / wp_kses_post depending on context */
 <span class="trash"><a style="color:red;" href="javascript:void(0);" data-meetingid="<?php echo $meeting->id; ?>" data-type="meeting" class="submitdelete delete-meeting"><?php _e( 'Trash', 'video-conferencing-with-zoom-api' ); ?></a> | </span>
```

### 🟡 XSS — `includes/views/live/tpl-list-meetings.php:135` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-list-meetings.php
+++ b/includes/views/live/tpl-list-meetings.php
@@ -135 +135 @@
+// FIX: esc_html( $meeting )   /* or esc_attr / wp_kses_post depending on context */
 <a href="javascript:void(0);" class="vczapi-meeting-state-change" data-type="shortcode" data-state="end" data-id="<?php echo $meeting->id ?>"><?php _e( 'Disable Join', 'video-conferencing-with-zoom-api' ); ?></a>
```

### 🟡 XSS — `includes/views/live/tpl-list-meetings.php:141` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-list-meetings.php
+++ b/includes/views/live/tpl-list-meetings.php
@@ -141 +141 @@
+// FIX: esc_html( $meeting )   /* or esc_attr / wp_kses_post depending on context */
 <a href="javascript:void(0);" class="vczapi-meeting-state-change" data-type="shortcode" data-state="resume" data-id="<?php echo $meeting->id ?>"><?php _e( 'Enable Join', 'video-conferencing-with-zoom-api' ); ?></a>
```

### 🟡 XSS — `includes/views/live/tpl-list-meetings.php:148` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-list-meetings.php
+++ b/includes/views/live/tpl-list-meetings.php
@@ -148 +148 @@
+// FIX: esc_html( $meeting )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo date( 'F j, Y, g:i a', strtotime( $meeting->created_at ) ); ?></td>
```

### 🔵 XSS — `includes/views/live/tpl-add-meetings.php:48` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-add-meetings.php
+++ b/includes/views/live/tpl-add-meetings.php
@@ -48 +48 @@
+                            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="<?php echo $user->id; ?>" <?php echo isset( $_GET['host_id'] ) && $_GET['host_id'] == $user->id ? 'selected' : null; ?>><?php echo $user->first_name . ' ( ' . $user->email . ' )'; ?></option>
```

### 🔵 XSS — `includes/views/webinars/tpl-add-webinar.php:48` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/views/webinars/tpl-add-webinar.php
+++ b/includes/views/webinars/tpl-add-webinar.php
@@ -48 +48 @@
+                            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="<?php echo $user->id; ?>" <?php echo isset( $_GET['host_id'] ) && $_GET['host_id'] == $user->id ? 'selected' : null; ?>><?php echo $user->first_name . ' ( ' . $user->email . ' )'; ?></option>
```

### ⚪ XSS — `includes/template-functions.php:193` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/template-functions.php
+++ b/includes/template-functions.php
@@ -193 +193 @@
+			// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 			echo Links::getJoinViaBrowserJoinLinks( $args, $meeting_id );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Timezone.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:set_timezone`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler set_timezone() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-zvc-admin-ajax.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zoom_dimiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-zvc-admin-sync.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vczapi_sync_user`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sync() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/template-functions.php:588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/template-functions.php
+++ b/includes/template-functions.php
@@ -588 +588 @@
+// FIX: esc_html( $localize )   /* or esc_attr / wp_kses_post depending on context */
 var zvc_ajx = <?php echo wp_json_encode( $localize ); ?>;
```

### ⚫ XSS — `includes/admin/class-zvc-admin-recordings.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-zvc-admin-recordings.php
+++ b/includes/admin/class-zvc-admin-recordings.php
@@ -103 +103 @@
+                        // FIX: esc_html( $host_recordings_link )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="<?php echo esc_url( $host_recordings_link ); ?>" <?php echo $host_id == $user->id ? 'selected' : false; ?>><?php echo $user->first_name . ' ( ' . $user->email . ' )'; ?></option>
```

### ⚫ XSS — `includes/views/live/tpl-add-meetings.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-add-meetings.php
+++ b/includes/views/live/tpl-add-meetings.php
@@ -22 +22 @@
+    // FIX: esc_html( $_GET['host_id'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="edit.php?post_type=zoom-meetings&page=zoom-video-conferencing<?php echo isset( $_GET['host_id'] ) ? '&host_id=' . esc_html( $_GET['host_id'] ) : false; ?>"><?php _e( 'Back to selected host Meetings list', 'video-conferencing-with-zoom-api' ); ?></a>
```

### ⚫ XSS — `includes/views/live/tpl-add-meetings.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-add-meetings.php
+++ b/includes/views/live/tpl-add-meetings.php
@@ -24 +24 @@
+    // FIX: esc_html( $_GET['host_id'] )   /* or esc_attr / wp_kses_post depending on context */
     <form action="edit.php?post_type=zoom-meetings&page=zoom-video-conferencing-add-meeting<?php echo isset( $_GET['host_id'] ) ? '&host_id=' . esc_html( $_GET['host_id'] ) : false; ?>" method="POST" class="zvc-meetings-form">
```

### ⚫ XSS — `includes/views/live/tpl-edit-meeting.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/live/tpl-edit-meeting.php
+++ b/includes/views/live/tpl-edit-meeting.php
@@ -36 +36 @@
+    // FIX: esc_html( $_GET['edit'] )   /* or esc_attr / wp_kses_post depending on context */
     <form action="edit.php?post_type=zoom-meetings&page=zoom-video-conferencing-add-meeting&edit=<?php echo esc_html( $_GET['edit'] ); ?>&host_id=<?php echo esc_html( $_GET['host_id'] ); ?>" method="POST" class="zvc-meetings-form">
```

### ⚫ XSS — `includes/views/webinars/tpl-add-webinar.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/webinars/tpl-add-webinar.php
+++ b/includes/views/webinars/tpl-add-webinar.php
@@ -22 +22 @@
+    // FIX: esc_html( $_GET['host_id'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="edit.php?post_type=zoom-meetings&page=zoom-video-conferencing-webinars<?php echo isset( $_GET['host_id'] ) ? '&host_id=' . esc_html( $_GET['host_id'] ) : false; ?>"><?php _e( 'Back to selected host Webinars list', 'video-conferencing-with-zoom-api' ); ?></a>
```

### ⚫ XSS — `includes/views/webinars/tpl-edit-webinar.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/webinars/tpl-edit-webinar.php
+++ b/includes/views/webinars/tpl-edit-webinar.php
@@ -25 +25 @@
+    // FIX: esc_html( $_GET['host_id'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="edit.php?post_type=zoom-meetings&page=zoom-video-conferencing-webinars<?php echo isset( $_GET['host_id'] ) ? '&host_id=' . esc_html( $_GET['host_id'] ) : false; ?>"><?php _e( 'Back to selected host Webinars list', 'video-conferencing-with-zoom-api' ); ?></a>
```

### ⚫ XSS — `templates/shortcode/zoom-recordings.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcode/zoom-recordings.php
+++ b/templates/shortcode/zoom-recordings.php
@@ -17 +17 @@
+            // FIX: esc_html( $_GET['date'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" name="date" id="vczapi-check-recording-date" class="vczapi-check-recording-date" value="<?php echo isset( $_GET['date'] ) ? esc_html( $_GET['date'] ) : date( 'F Y' ); ?>"/> <input type="submit" name="fetch_recordings" value="<?php _e( 'Check', 'video-conferencing-with-zoom-api' ); ?>">
```

---

```
======================================
Round Summary

Target:          video-conferencing-with-zoom-api
Version:         4.6.8
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      16  FalsePositives(x-verified): 8
Root Cause:      echo $recordings->message;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
