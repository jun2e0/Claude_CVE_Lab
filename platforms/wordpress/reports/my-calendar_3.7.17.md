# Vulnerability Scan Report — `my-calendar` v3.7.17

- Generated: 2026-07-23 13:00:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38e049a6f74020603cad12eee406ac938b63c636d3e3274b64732205b1cd0089`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 35 |

## Findings (candidates / confirmed)

### 🟠 XSS — `my-calendar-print.php:21` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/my-calendar-print.php
+++ b/my-calendar-print.php
@@ -21 +21 @@
+	// FIX: esc_html( $_GET['cid'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( isset( $_GET['cid'] ) && 'mc-print-view' === $_GET['cid'] ) {
```

### 🟢 SSRF — `my-calendar-output.php:829` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $event)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/my-calendar-output.php
+++ b/my-calendar-output.php
@@ -829 +829 @@
+// FIX: wp_http_validate_url( $remote ) + host allowlist before the request
 $remote = wp_remote_get( $event->event_image );
```

### 🔵 XSS — `my-calendar-output.php:2067` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/my-calendar-output.php
+++ b/my-calendar-output.php
@@ -2067 +2067 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		if ( 'mc-print-view' === $id && isset( $_GET['searched'] ) && $_GET['searched'] ) {
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `my-calendar-event-editor.php:2486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-editor.php
+++ b/my-calendar-event-editor.php
@@ -2486 +2486 @@
+				// FIX: json_decode($location_access) OR unserialize($location_access, ['allowed_classes' => false])
 				$location_access   = ! empty( $post['event_access_hidden'] ) ? unserialize( $post['event_access_hidden'] ) : $location_access;
```

### ⚫ SQLI — `my-calendar-event-manager.php:757` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches wpdb->get_results, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -757 +757 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $events )   /* never interpolate raw */
 			$events     = $wpdb->get_results( $wpdb->prepare( 'SELECT e.event_id FROM ' . my_calendar_table() . " AS e $join $limit ORDER BY $sortbyvalue " . 'LIMIT %d, %d', $query['query'], $query['items_per_page'] ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ SQLI — `my-calendar-event-manager.php:763` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wpdb->get_col, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -763 +763 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $found_rows )   /* never interpolate raw */
 			$found_rows = $wpdb->get_col( 'SELECT COUNT(*) FROM  ' . my_calendar_table() . ' AS e ' . $join . ' JOIN ' . my_calendar_categories_table() . " AS c WHERE e.event_category = c.category_id $limit ORDER BY c.category_name $sortbydirection" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `my-calendar-access-terms.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-access-terms.php
+++ b/my-calendar-access-terms.php
@@ -190 +190 @@
+		// FIX: esc_html( $heading )   /* or esc_attr / wp_kses_post depending on context */
 		<h1 class="wp-heading-inline"><?php echo esc_html( $heading ); ?></h1>
```

### ⚫ XSS — `my-calendar-access-terms.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-access-terms.php
+++ b/my-calendar-access-terms.php
@@ -191 +191 @@
+		// FIX: esc_html( $base_link )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( $base_link ); ?>" class="page-title-action"><?php esc_html_e( 'Add New', 'my-calendar' ); ?></a>
```

### ⚫ XSS — `my-calendar-access-terms.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-access-terms.php
+++ b/my-calendar-access-terms.php
@@ -219 +219 @@
+						// FIX: esc_html( $base_link )   /* or esc_attr / wp_kses_post depending on context */
 						<form id="my-calendar" method="post" action="<?php echo esc_url( $base_link ); ?>">
```

### ⚫ XSS — `my-calendar-access-terms.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-access-terms.php
+++ b/my-calendar-access-terms.php
@@ -285 +285 @@
+					// FIX: esc_html( $heading )   /* or esc_attr / wp_kses_post depending on context */
 					<h2><?php echo esc_html( $heading ); ?></h2>
```

### ⚫ XSS — `my-calendar-categories.php:936` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-categories.php
+++ b/my-calendar-categories.php
@@ -936 +936 @@
+						// FIX: esc_html( $mcnonce )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( add_query_arg( '_mcnonce', $mcnonce, admin_url( "admin.php?page=my-calendar-categories&amp;mode=delete&amp;category_id=$cat->category_id" ) ) ); ?>" class="delete" onclick="return confirm('<?php esc_html_e( 'Are you sure you want to delete this category?', 'my-calendar' ); ?>')"><?php echo wp_kses_post( $delete_cat ); ?></a>
```

### ⚫ XSS — `my-calendar-design.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-design.php
+++ b/my-calendar-design.php
@@ -57 +57 @@
+							// FIX: esc_html( $_GET['mc_template'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ( isset( $_GET['mc_template'] ) && 'add-new' === $_GET['mc_template'] ) ? '' : wp_kses_post( '<a class="button button-compact" href="' . esc_url( add_query_arg( 'mc_template', 'add-new', admin_url( 'admin.php?page=my-calendar-design' ) ) ) . '#my-calendar-templates">' . __( 'Add New Template', 'my-calendar' ) . '</a>' );
```

### ⚫ XSS — `my-calendar-event-editor.php:1643` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-editor.php
+++ b/my-calendar-event-editor.php
@@ -1643 +1643 @@
+		// FIX: esc_html( $_GET['ref'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" name="ref" value="' . esc_url( $_GET['ref'] ) . '" />';
```

### ⚫ XSS — `my-calendar-event-editor.php:1650` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-editor.php
+++ b/my-calendar-event-editor.php
@@ -1650 +1650 @@
+		// FIX: esc_html( $_GET['date'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" name="event_instance" value="' . (int) $_GET['date'] . '"/>';
```

### ⚫ XSS — `my-calendar-event-editor.php:3342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-editor.php
+++ b/my-calendar-event-editor.php
@@ -3342 +3342 @@
+	// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post( $output );
```

### ⚫ SQLI — `my-calendar-event-manager.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -228 +228 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result   = $wpdb->get_results( $wpdb->prepare( 'SELECT event_title, event_author FROM ' . my_calendar_table() . ' WHERE event_id=%d', $event_id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `my-calendar-event-manager.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -245 +245 @@
+						// FIX: esc_html( $_GET['date'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="event_instance" value="<?php echo (int) $_GET['date']; ?>"/>
```

### ⚫ XSS — `my-calendar-event-manager.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -250 +250 @@
+						// FIX: esc_html( $_GET['ref'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="ref" value="<?php echo esc_url( $_GET['ref'] ); ?>" />
```

### ⚫ XSS — `my-calendar-event-manager.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -254 +254 @@
+						// FIX: esc_html( $event_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="event_id" value="<?php echo esc_attr( $event_id ); ?>"/>
```

### ⚫ SQLI — `my-calendar-event-manager.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -276 +276 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->get_results( $wpdb->prepare( 'UPDATE ' . my_calendar_table() . ' SET event_approved = 1 WHERE event_id=%d', $event_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ SQLI — `my-calendar-event-manager.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -278 +278 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->get_results( $wpdb->prepare( 'UPDATE ' . my_calendar_table() . ' SET event_flagged = 0 WHERE event_id=%d', $event_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ SQLI — `my-calendar-event-manager.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -303 +303 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->get_results( $wpdb->prepare( 'UPDATE ' . my_calendar_table() . ' SET event_approved = 2 WHERE event_id=%d', $event_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `my-calendar-event-manager.php:489` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -489 +489 @@
+		// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 		<option value="<?php echo esc_attr( $action ); ?>"><?php echo esc_html( $label ); ?></option>
```

### ⚫ SQLI — `my-calendar-event-manager.php:762` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -762 +762 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $events )   /* never interpolate raw */
 			$events     = $wpdb->get_results( $wpdb->prepare( 'SELECT DISTINCT e.event_id FROM ' . my_calendar_table() . ' AS e ' . $join . ' JOIN ' . my_calendar_categories_table() . " AS c WHERE e.event_category = c.category_id $limit ORDER BY c.category_name $sortbydirection " . 'LIMIT %d, %d', $query['query'], $query['items_per_page'] ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `my-calendar-event-manager.php:806` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -806 +806 @@
+			// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 			<form action="<?php echo esc_url( add_query_arg( $_GET, admin_url( 'admin.php' ) ) ); ?>" method="post">
```

### ⚫ XSS — `my-calendar-event-manager.php:1014` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -1014 +1014 @@
+							// FIX: esc_html( $mcnonce )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="<?php echo esc_url( add_query_arg( '_mcnonce', $mcnonce, admin_url( "admin.php?page=my-calendar-manage&amp;mode=$mo&amp;limit=$limit&amp;event_id=$event->event_id" ) ) ); ?>" class='<?php echo esc_attr( $mo ); ?>' aria-describedby='event<?php echo absint( $event->event_id ); ?>'><?php echo esc_html( $te ); ?></a>
```

### ⚫ SQLI — `my-calendar-event-manager.php:1202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-event-manager.php
+++ b/my-calendar-event-manager.php
@@ -1202 +1202 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $event )   /* never interpolate raw */
 				$event = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . my_calendar_table() . ' WHERE event_id=%d LIMIT 1', $event_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ SQLI — `my-calendar-group-manager.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-group-manager.php
+++ b/my-calendar-group-manager.php
@@ -789 +789 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $events )   /* never interpolate raw */
 	$events      = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . my_calendar_table() . " $limit ORDER BY $sortbyvalue $sortbydirection LIMIT %d, %d", $query_limit, $items_per_page ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `my-calendar-group-manager.php:821` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-group-manager.php
+++ b/my-calendar-group-manager.php
@@ -821 +821 @@
+					// FIX: esc_html( $_GET['limit'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a <?php echo ( isset( $_GET['limit'] ) && 'grouped' === $_GET['limit'] ) ? ' class="active-link"' : ''; ?> href="<?php echo esc_url( admin_url( 'admin.php?page=my-calendar-manage&groups=true&amp;limit=grouped#my-calendar-admin-table' ) ); ?>"><?php esc_html_e( 'Grouped Events', 'my-calendar' ); ?></a>
```

### ⚫ XSS — `my-calendar-group-manager.php:824` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-group-manager.php
+++ b/my-calendar-group-manager.php
@@ -824 +824 @@
+					// FIX: esc_html( $_GET['limit'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a <?php echo ( isset( $_GET['limit'] ) && 'ungrouped' === $_GET['limit'] ) ? ' class="active-link"' : ''; ?> href="<?php echo esc_url( admin_url( 'admin.php?page=my-calendar-manage&groups=true&amp;limit=ungrouped#my-calendar-admin-table' ) ); ?>"><?php esc_html_e( 'Ungrouped Events', 'my-calendar' ); ?></a>
```

### ⚫ XSS — `my-calendar-group-manager.php:827` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-group-manager.php
+++ b/my-calendar-group-manager.php
@@ -827 +827 @@
+					// FIX: esc_html( $_GET['limit'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a <?php echo ( isset( $_GET['limit'] ) && 'all' === $_GET['limit'] || ! isset( $_GET['limit'] ) ) ? ' class="active-link"' : ''; ?> href="<?php echo esc_url( admin_url( 'admin.php?page=my-calendar-manage&groups=true#my-calendar-admin-table' ) ); ?>"><?php esc_html_e( 'All', 'my-calendar' ); ?></a>
```

### ⚫ XSS — `my-calendar-group-manager.php:987` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-group-manager.php
+++ b/my-calendar-group-manager.php
@@ -987 +987 @@
+					// FIX: esc_html( $_GET['limit'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a <?php echo ( isset( $_GET['limit'] ) && 'grouped' === $_GET['limit'] ) ? ' class="active-link"' : ''; ?> href="<?php echo esc_url( admin_url( 'admin.php?page=my-calendar-manage&groups=true&amp;limit=grouped#my-calendar-admin-table' ) ); ?>"><?php esc_html_e( 'Grouped Events', 'my-calendar' ); ?></a>
```

### ⚫ XSS — `my-calendar-group-manager.php:990` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-group-manager.php
+++ b/my-calendar-group-manager.php
@@ -990 +990 @@
+					// FIX: esc_html( $_GET['limit'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a <?php echo ( isset( $_GET['limit'] ) && 'ungrouped' === $_GET['limit'] ) ? ' class="active-link"' : ''; ?> href="<?php echo esc_url( admin_url( 'admin.php?page=my-calendar-manage&groups=true&amp;limit=ungrouped#my-calendar-admin-table' ) ); ?>"><?php esc_html_e( 'Ungrouped Events', 'my-calendar' ); ?></a>
```

### ⚫ XSS — `my-calendar-group-manager.php:993` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-group-manager.php
+++ b/my-calendar-group-manager.php
@@ -993 +993 @@
+					// FIX: esc_html( $_GET['limit'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a <?php echo ( isset( $_GET['limit'] ) && 'all' === $_GET['limit'] || ! isset( $_GET['limit'] ) ) ? ' class="active-link"' : ''; ?> href="<?php echo esc_url( admin_url( 'admin.php?page=my-calendar-manage&groups=true#my-calendar-admin-table' ) ); ?>"><?php esc_html_e( 'All', 'my-calendar' ); ?></a>
```

### ⚫ XSS — `my-calendar-location-manager.php:332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-location-manager.php
+++ b/my-calendar-location-manager.php
@@ -332 +332 @@
+					// FIX: esc_html( $_POST['mcl'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type='text' name='mcl' id='mc_search' value='<?php echo ( isset( $_POST['mcl'] ) ) ? esc_attr( $_POST['mcl'] ) : ''; ?>'/>
```

### ⚫ XSS — `my-calendar-location-manager.php:338` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-location-manager.php
+++ b/my-calendar-location-manager.php
@@ -338 +338 @@
+	// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 	<form action="<?php echo esc_url( add_query_arg( $_GET, admin_url( 'admin.php' ) ) ); ?>" method="post">
```

### ⚫ SQLI — `my-calendar-locations.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-locations.php
+++ b/my-calendar-locations.php
@@ -453 +453 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 	$results  = $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . my_calendar_locations_table() . ' WHERE location_id=%d', $location ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ SQLI — `my-calendar-locations.php:1422` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/my-calendar-locations.php
+++ b/my-calendar-locations.php
@@ -1422 +1422 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 	$results = $wpdb->get_results( $wpdb->prepare( 'SELECT location_id,location_label,location_street FROM ' . my_calendar_locations_table() . ' WHERE ' . esc_sql( $where ) . ' = %s ORDER BY ' . esc_sql( $orderby ) . ' ' . esc_sql( $order ), $is ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

---

```
======================================
Round Summary

Target:          my-calendar
Version:         3.7.17
Finding:         xss via print
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 35
Root Cause:      if ( isset( $_GET['cid'] ) && 'mc-print-view' === $_GET['cid'] ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
