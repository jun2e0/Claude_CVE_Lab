# Vulnerability Scan Report — `rsvp` v2.7.18

- Generated: 2026-08-28 13:32:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b474b49497409bcbe3a299902a8a648b8fd60d7b2cd4916cafcb03c77010a7d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 19 |

> Knowledge base has 19 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `includes/class-rsvp-helper.php:426` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-helper.php
+++ b/includes/class-rsvp-helper.php
@@ -426 +426 @@
+// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 echo $csv;
```

### ⚫ SQLI — `includes/class-rsvp-admin.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-admin.php
+++ b/includes/class-rsvp-admin.php
@@ -318 +318 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $attendee )   /* never interpolate raw */
 					$attendee = $wpdb->get_row( 'SELECT id, firstName, lastName, email, personalGreeting, rsvpStatus, passcode FROM ' . ATTENDEES_TABLE . ' WHERE id = ' . absint( $_GET['id'] ) );
```

### ⚫ XSS — `includes/class-rsvp-attendees-list-table.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-attendees-list-table.php
+++ b/includes/class-rsvp-attendees-list-table.php
@@ -282 +282 @@
+					   // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo( isset( $_GET['s'] ) && ! empty( $_GET['s'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) : '' ); ?>">
```

### ⚫ XSS — `includes/class-rsvp-attendees-list-table.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-attendees-list-table.php
+++ b/includes/class-rsvp-attendees-list-table.php
@@ -285 +285 @@
+					   // FIX: esc_html( $_GET['pagesize'] )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo( isset( $_GET['pagesize'] ) && ! empty( $_GET['pagesize'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['pagesize'] ) ) ) : esc_attr( $pagesize ) ); ?>">
```

### ⚫ XSS — `includes/class-rsvp-events-list-table.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-events-list-table.php
+++ b/includes/class-rsvp-events-list-table.php
@@ -115 +115 @@
+					   // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo( isset( $_GET['s'] ) && ! empty( $_GET['s'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) : '' ); ?>">
```

### ⚫ SQLI — `includes/class-rsvp-helper.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-helper.php
+++ b/includes/class-rsvp-helper.php
@@ -102 +102 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . ATTENDEE_ANSWERS . ' WHERE attendeeID = %d', absint( $_REQUEST['id'] ) ) );
```

### ⚫ XSS — `includes/class-rsvp-list-table.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-list-table.php
+++ b/includes/class-rsvp-list-table.php
@@ -368 +368 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_sql_orderby( wp_unslash( $_REQUEST['orderby'] ) ) ) . '">';
```

### ⚫ XSS — `includes/class-rsvp-list-table.php:371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-list-table.php
+++ b/includes/class-rsvp-list-table.php
@@ -371 +371 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) . '">';
```

### ⚫ XSS — `includes/class-rsvp-list-table.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-list-table.php
+++ b/includes/class-rsvp-list-table.php
@@ -374 +374 @@
+				// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( sanitize_mime_type( wp_unslash( $_REQUEST['post_mime_type'] ) ) ) . '">';
```

### ⚫ XSS — `includes/class-rsvp-list-table.php:377` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-list-table.php
+++ b/includes/class-rsvp-list-table.php
@@ -377 +377 @@
+				// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="detached" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['detached'] ) ) ) . '">';
```

### ⚫ SQLI — `includes/class-rsvp-questions-list-table.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-questions-list-table.php
+++ b/includes/class-rsvp-questions-list-table.php
@@ -45 +45 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 			$data = $wpdb->get_results( $wpdb->prepare( $sql, sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) );
```

### ⚫ XSS — `includes/class-rsvp-questions-list-table.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-questions-list-table.php
+++ b/includes/class-rsvp-questions-list-table.php
@@ -209 +209 @@
+					   // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo( isset( $_GET['s'] ) && ! empty( $_GET['s'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) : '' ); ?>">
```

### ⚫ XSS — `includes/class-rsvp-questions-list-table.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rsvp-questions-list-table.php
+++ b/includes/class-rsvp-questions-list-table.php
@@ -212 +212 @@
+					   // FIX: esc_html( $_GET['pagesize'] )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo( isset( $_GET['pagesize'] ) && ! empty( $_GET['pagesize'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['pagesize'] ) ) ) : esc_attr( wp_unslash( $pagesize ) ) ); ?>">
```

### ⚫ SQLI — `includes/rsvp_frontend.inc.php:1341` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/rsvp_frontend.inc.php
+++ b/includes/rsvp_frontend.inc.php
@@ -1341 +1341 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $attendee )   /* never interpolate raw */
 		$attendee = $wpdb->get_row( $wpdb->prepare( $sql, absint( $_POST['attendeeID'] ) ) );
```

### ⚫ SQLI — `wp-rsvp.php:338` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-rsvp.php
+++ b/wp-rsvp.php
@@ -338 +338 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $qRs )   /* never interpolate raw */
 			$qRs = $wpdb->get_results( $wpdb->prepare( 'SELECT id, question, questionTypeID, permissionLevel FROM ' . QUESTIONS_TABLE . ' WHERE id = %d', absint( $_GET['id'] ) ) );
```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/class-rsvp-review.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:epsilon_rsvp_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `includes/class-rsvp-review.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=rsvp-rate-time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `includes/class-rsvp-review.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=rsvp-rate-time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/rsvp_frontend.inc.php:1095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis nonce: handler rsvp_handlersvp is [PUBLIC | HIGH] with guard=rsvp_access_ and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          rsvp
Version:         2.7.18
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 19
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
