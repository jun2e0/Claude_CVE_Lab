# Vulnerability Scan Report — `wp-tao` v1.3.1

- Generated: 2026-08-21 11:53:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fd90ed9ca731e857378d5237bc685d9b564aff644143ff1ccf90c6c485e1d709`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 5 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/views/elements/datepicker.php:33` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/datepicker.php
+++ b/includes/admin/views/elements/datepicker.php
@@ -33 +33 @@
+					// FIX: esc_html( $start )   /* or esc_attr / wp_kses_post depending on context */
 					echo $start . ' &ndash; ' . $end;
```

### 🟠 XSS — `includes/admin/views/elements/datepicker.php:145` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/datepicker.php
+++ b/includes/admin/views/elements/datepicker.php
@@ -145 +145 @@
+						// FIX: esc_html( $args[ 'start_date_name' ] )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="<?php echo $args[ 'start_date_name' ]; ?>" value="<?php echo isset( $_GET[ 'ds' ] ) && is_numeric( $_GET[ 'ds' ] ) ? date_i18n( 'Y-m-d', $_GET[ 'ds' ] ) : ''; ?>" placeholder="<?php echo date( 'Y-m-d', $args[ 'start_ts' ] ); ?>" type="text" class="wptao-date-input wptao-date-range-box">
```

### 🟠 XSS — `includes/admin/views/elements/datepicker.php:147` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/datepicker.php
+++ b/includes/admin/views/elements/datepicker.php
@@ -147 +147 @@
+						// FIX: esc_html( $args[ 'end_date_name' ] )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="<?php echo $args[ 'end_date_name' ]; ?>" value="<?php echo isset( $_GET[ 'de' ] ) && is_numeric( $_GET[ 'de' ] ) ? date_i18n( 'Y-m-d', $_GET[ 'de' ] ) : ''; ?>" placeholder="<?php echo date( 'Y-m-d', $args[ 'end_ts' ] ); ?>" type="text" class="wptao-date-input wptao-date-range-box">
```

### 🟠 XSS — `includes/admin/views/elements/datepicker.php:160` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/datepicker.php
+++ b/includes/admin/views/elements/datepicker.php
@@ -160 +160 @@
+					// FIX: esc_html( $_GET[ 'dr' ] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="dr" value="<?php echo isset( $_GET[ 'dr' ] ) ? sanitize_title( $_GET[ 'dr' ] ) : 'custom'; ?>" />
```

### 🟡 SQLI — `includes/admin/class-wptao-admin-users-list.php:144` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wptao-admin-users-list.php
+++ b/includes/admin/class-wptao-admin-users-list.php
@@ -144 +144 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_var( $sql );
```

### 🟢 RCE — `includes/class-wptao-events.php:530` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $action/$args)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-wptao-events.php
+++ b/includes/class-wptao-events.php
@@ -530 +530 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 call_user_func( $args->callback, $eid, $args );
```

### ⚪ XSS — `includes/admin/views/elements/timeline-filter.php:63` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/timeline-filter.php
+++ b/includes/admin/views/elements/timeline-filter.php
@@ -63 +63 @@
+							// FIX: esc_html( $_GET[ 'identified' ] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="both" <?php echo!isset( $_GET[ 'identified' ] ) || !in_array( $_GET[ 'identified' ], array( '0', '1' ) ) ? 'selected="selected"' : ''; ?>><?php _e( 'Show all', 'wp-tao' ); ?></option>
```

### ⚪ XSS — `includes/admin/views/elements/timeline-filter.php:64` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/timeline-filter.php
+++ b/includes/admin/views/elements/timeline-filter.php
@@ -64 +64 @@
+							// FIX: esc_html( $_GET[ 'identified' ] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="identified" <?php echo isset( $_GET[ 'identified' ] ) && $_GET[ 'identified' ] === '1' ? 'selected="selected"' : ''; ?>><?php _e( 'Identified only', 'wp-tao' ); ?></option>
```

### ⚪ XSS — `includes/admin/views/elements/timeline-filter.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/timeline-filter.php
+++ b/includes/admin/views/elements/timeline-filter.php
@@ -65 +65 @@
+							// FIX: esc_html( $_GET[ 'identified' ] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="unidentified" <?php echo isset( $_GET[ 'identified' ] ) && $_GET[ 'identified' ] === '0' ? 'selected="selected"' : ''; ?>><?php _e( 'Unidentified only', 'wp-tao' ); ?></option>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wptao-events.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wptao_event`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler add_track_event_ajax() writes option/meta/user/post (via a helper it calls), dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/views/elements/timeline.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=time_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/views/elements/datepicker.php:160` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/views/elements/timeline-filter.php:64` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/views/elements/timeline-filter.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-wptao-helpers.php:523` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/admin/class-wptao-admin-users-list.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wptao-admin-users-list.php
+++ b/includes/admin/class-wptao-admin-users-list.php
@@ -74 +74 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER[ 'REQUEST_URI' ], home_url() ) )
 			wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), stripslashes( $_SERVER[ 'REQUEST_URI' ] ) ) );
```

### ⚫ XSS — `includes/admin/views/elements/report-filter.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/report-filter.php
+++ b/includes/admin/views/elements/report-filter.php
@@ -23 +23 @@
+							// FIX: esc_html( $_GET[ 'ipp' ] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo isset( $_GET[ 'ipp' ] ) && is_numeric( $_GET[ 'ipp' ] ) ? (int) abs( $_GET[ 'ipp' ] ) : esc_attr( $this->items_per_page ); ?>
```

### ⚫ XSS — `includes/admin/views/elements/report-filter.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/report-filter.php
+++ b/includes/admin/views/elements/report-filter.php
@@ -30 +30 @@
+								// FIX: esc_html( $_GET[ 'ipp' ] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="number" id="wptao-row-reports-number" name="wptao-row-reports-number" class="small-text" value="<?php echo isset( $_GET[ 'ipp' ] ) && is_numeric( $_GET[ 'ipp' ] ) ? (int) abs( $_GET[ 'ipp' ] ) : esc_attr( $this->items_per_page ); ?>" />
```

### ⚫ XSS — `includes/admin/views/elements/timeline-filter.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/timeline-filter.php
+++ b/includes/admin/views/elements/timeline-filter.php
@@ -31 +31 @@
+						// FIX: esc_html( $cat_name )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="<?php echo sanitize_title( $cat_name ); ?>-cat"><input type="checkbox" <?php echo isset( $_GET[ 'cat' ] ) && in_array( $cat_name, explode( ',', $_GET[ 'cat' ] ) ) ? 'checked="checked"' : ''; ?> value="<?php echo sanitize_title( $cat_name ); ?>" id="<?php echo sanitize_title( $cat_name ); ?>-cat" name="cat[]" class="hide-column-tog"><?php echo esc_attr( $cat_title ); ?></label>
```

### ⚫ XSS — `includes/admin/views/elements/timeline-filter.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/timeline-filter.php
+++ b/includes/admin/views/elements/timeline-filter.php
@@ -41 +41 @@
+						// FIX: esc_html( $action[ 'id' ] )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="<?php echo sanitize_title( $action[ 'id' ] ); ?>"><input type="checkbox" <?php echo isset( $_GET[ 'a' ] ) && in_array( $action[ 'id' ], explode( ',', $_GET[ 'a' ] ) ) ? 'checked="checked"' : ''; ?> value="<?php echo sanitize_title( $action[ 'id' ] ); ?>" id="<?php echo sanitize_title( $action[ 'id' ] ); ?>" name="a[]" class="hide-column-tog"><?php echo esc_attr( $action[ 'title' ] ); ?></label>
```

### ⚫ XSS — `includes/admin/views/elements/timeline-filter.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/timeline-filter.php
+++ b/includes/admin/views/elements/timeline-filter.php
@@ -51 +51 @@
+						// FIX: esc_html( $tag )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="<?php echo sanitize_title( $tag->tag ); ?>"><input type="checkbox" <?php echo isset( $_GET[ 'tags' ] ) && in_array( $tag->id, explode( ',', $_GET[ 'tags' ] ) ) ? 'checked="checked"' : ''; ?> value="<?php echo sanitize_title( $tag->id ); ?>" id="<?php echo sanitize_title( $tag->tag ); ?>" name="tags[]" class="hide-column-tog"><?php echo esc_attr( $tag->tag ); ?></label>
```

### ⚫ XSS — `includes/admin/views/elements/timeline-filter.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/elements/timeline-filter.php
+++ b/includes/admin/views/elements/timeline-filter.php
@@ -70 +70 @@
+			// FIX: esc_html( $_GET[ 'ipp' ] )   /* or esc_attr / wp_kses_post depending on context */
 			<label for="edit_post_per_page"><?php _e( 'Events per page:', 'wp-tao' ); ?> <input type="number" name="wptao-events-number" class="small-text" value="<?php echo isset( $_GET[ 'ipp' ] ) && is_numeric( $_GET[ 'ipp' ] ) ? (int) abs( $_GET[ 'ipp' ] ) : esc_attr( TAO()->events->events_per_page ); ?>" /></label>
```

---

```
======================================
Round Summary

Target:          wp-tao
Version:         1.3.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 7
Root Cause:      echo $start . ' &ndash; ' . $end;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
