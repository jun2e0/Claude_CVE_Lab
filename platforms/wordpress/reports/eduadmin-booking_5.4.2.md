# Vulnerability Scan Report — `eduadmin-booking` v5.4.2

- Generated: 2026-09-01 04:42:30Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `44cb7f61991ff24fba0b0116bde6f425760a728f635e7fc5f8aafcdf7f430d26`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 8 |
| ⚫ likely_false_positive | 27 |

> Knowledge base has 36 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/edu-options.php:79` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/edu-options.php
+++ b/includes/edu-options.php
@@ -79 +79 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<link rel=\"canonical\" href=\"" . get_home_url() . $_SERVER['REQUEST_URI'] . "\" />\n";
```

### 🔶 XSS — `content/template/bookingTemplate/event-selector.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=eduadmin-date-eventDates-detail-custom-format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `content/template/bookingTemplate/template_A.php:23` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=eduadmin-booking-form-javascript)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `content/template/detailTemplate/blocks/event-list.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=eduadmin-booking-form-javascript)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `content/template/listTemplate/list-events.php:185` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=eduadmin-booking-form-javascript)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `content/template/programme/book.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=eduadmin-booking-form-javascript)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `content/template/detailTemplate/course-info.php:116` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=eduadmin-courseLevel-, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `eduadmin.php:266` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `eduadmin.php:798` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=eduadmin-newapi-token__, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `content/template/bookingTemplate/-login-form.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/bookingTemplate/-login-form.php
+++ b/content/template/bookingTemplate/-login-form.php
@@ -5 +5 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="eduReturnUrl" value="<?php echo esc_attr( $_SERVER['REQUEST_URI'] ); ?>" />
```

### ⚫ XSS — `content/template/bookingTemplate/customer-view.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/bookingTemplate/customer-view.php
+++ b/content/template/bookingTemplate/customer-view.php
@@ -210 +210 @@
+				       // FIX: esc_html( $_POST['purchaseOrderNumber'] )   /* or esc_attr / wp_kses_post depending on context */
 				       value="<?php echo @esc_attr( ! empty( $_POST['purchaseOrderNumber'] ) ? $_POST['purchaseOrderNumber'] : '' ); ?>" />
```

### ⚫ XSS — `content/template/bookingTemplate/login-view.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/bookingTemplate/login-view.php
+++ b/content/template/bookingTemplate/login-view.php
@@ -13 +13 @@
+	     // FIX: esc_html( $_REQUEST['eid'] )   /* or esc_attr / wp_kses_post depending on context */
 	     data-eventid="<?php echo( isset( $_REQUEST['eid'] ) ? esc_attr( sanitize_text_field( $_REQUEST['eid'] ) ) : '' ); ?>">
```

### ⚫ XSS — `content/template/bookingTemplate/login-view.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/bookingTemplate/login-view.php
+++ b/content/template/bookingTemplate/login-view.php
@@ -15 +15 @@
+			// FIX: esc_html( $_REQUEST['eid'] )   /* or esc_attr / wp_kses_post depending on context */
 			action="<?php echo( isset( $_REQUEST['eid'] ) ? '?eid=' . esc_attr( sanitize_text_field( $_REQUEST['eid'] ) ) : '' ); ?>"
```

### ⚫ XSS — `content/template/bookingTemplate/template_A.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/bookingTemplate/template_A.php
+++ b/content/template/bookingTemplate/template_A.php
@@ -130 +130 @@
+			     // FIX: esc_html( $_REQUEST['eid'] )   /* or esc_attr / wp_kses_post depending on context */
 			     data-eventid="<?php echo( isset( $_REQUEST['eid'] ) ? esc_attr( sanitize_text_field( $_REQUEST['eid'] ) ) : '' ); ?>">
```

### ⚫ XSS — `content/template/detailTemplate/blocks/event-list.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/detailTemplate/blocks/event-list.php
+++ b/content/template/detailTemplate/blocks/event-list.php
@@ -51 +51 @@
+     // FIX: esc_html( $_REQUEST['edu-region'] )   /* or esc_attr / wp_kses_post depending on context */
      data-region="<?php echo esc_attr( ( ! empty( $_REQUEST['edu-region'] ) ? sanitize_text_field( $_REQUEST['edu-region'] ) : '' ) ); ?>"
```

### ⚫ XSS — `content/template/detailTemplate/blocks/event-list.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/detailTemplate/blocks/event-list.php
+++ b/content/template/detailTemplate/blocks/event-list.php
@@ -52 +52 @@
+	// FIX: esc_html( $_GET['eid'] )   /* or esc_attr / wp_kses_post depending on context */
 	<?php echo( isset( $_GET['eid'] ) ? ' data-eid="' . intval( $_GET['eid'] ) . '"' : '' ); ?>
```

### ⚫ XSS — `content/template/detailTemplate/template_A.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/detailTemplate/template_A.php
+++ b/content/template/detailTemplate/template_A.php
@@ -22 +22 @@
+		     // FIX: esc_html( $_REQUEST['eid'] )   /* or esc_attr / wp_kses_post depending on context */
 		     data-eventid="<?php echo( isset( $_REQUEST['eid'] ) ? esc_attr( sanitize_text_field( $_REQUEST['eid'] ) ) : '' ); ?>">
```

### ⚫ XSS — `content/template/detailTemplate/template_B.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/detailTemplate/template_B.php
+++ b/content/template/detailTemplate/template_B.php
@@ -23 +23 @@
+		     // FIX: esc_html( $_REQUEST['eid'] )   /* or esc_attr / wp_kses_post depending on context */
 		     data-eventid="<?php echo( isset( $_REQUEST['eid'] ) ? esc_attr( sanitize_text_field( $_REQUEST['eid'] ) ) : '' ); ?>">
```

### ⚫ XSS — `content/template/listTemplate/list-courses.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/list-courses.php
+++ b/content/template/listTemplate/list-courses.php
@@ -150 +150 @@
+     // FIX: esc_html( $_REQUEST['searchCourses'] )   /* or esc_attr / wp_kses_post depending on context */
      data-search="<?php echo esc_attr( ( ! empty( $_REQUEST['searchCourses'] ) ? sanitize_text_field( $_REQUEST['searchCourses'] ) : '' ) ); ?>"
```

### ⚫ XSS — `content/template/listTemplate/list-events.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/list-events.php
+++ b/content/template/listTemplate/list-events.php
@@ -201 +201 @@
+     // FIX: esc_html( $_REQUEST['searchCourses'] )   /* or esc_attr / wp_kses_post depending on context */
      data-search="<?php echo esc_attr( ( ! empty( $_REQUEST['searchCourses'] ) ? sanitize_text_field( $_REQUEST['searchCourses'] ) : '' ) ); ?>"
```

### ⚫ XSS — `content/template/listTemplate/list-events.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/list-events.php
+++ b/content/template/listTemplate/list-events.php
@@ -202 +202 @@
+     // FIX: esc_html( $_REQUEST['edu-region'] )   /* or esc_attr / wp_kses_post depending on context */
      data-region="<?php echo esc_attr( ( ! empty( $_REQUEST['edu-region'] ) ? sanitize_text_field( $_REQUEST['edu-region'] ) : '' ) ); ?>"
```

### ⚫ XSS — `content/template/listTemplate/search-form.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/search-form.php
+++ b/content/template/listTemplate/search-form.php
@@ -21 +21 @@
+									// FIX: esc_html( $address['LocationId'] )   /* or esc_attr / wp_kses_post depending on context */
 									echo '<option value="' . intval( $address['LocationId'] ) . '"' . ( ! empty( $_REQUEST['eduadmin-city'] ) && intval( $_REQUEST['eduadmin-city'] ) === $address['LocationId'] ? ' selected="selected"' : '' ) . '>' . esc_html( $address['City'] ) . '</option>';  // Input var okay.
```

### ⚫ XSS — `content/template/listTemplate/search-form.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/search-form.php
+++ b/content/template/listTemplate/search-form.php
@@ -36 +36 @@
+								// FIX: esc_html( $subj )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<option value="' . intval( $subj ) . '"' . ( ! empty( $_REQUEST['eduadmin-subject'] ) && intval( $_REQUEST['eduadmin-subject'] ) === $subj ? ' selected="selected"' : '' ) . '>' . esc_html( $val ) . '</option>'; // Input var okay.
```

### ⚫ XSS — `content/template/listTemplate/search-form.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/search-form.php
+++ b/content/template/listTemplate/search-form.php
@@ -49 +49 @@
+								// FIX: esc_html( $subj['CategoryId'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<option value="' . intval( $subj['CategoryId'] ) . '"' . ( ! empty( $_REQUEST['eduadmin-category'] ) && intval( $_REQUEST['eduadmin-category'] ) === $subj['CategoryId'] ? ' selected="selected"' : '' ) . '>' . esc_html( $subj['CategoryName'] ) . '</option>'; // Input var okay.
```

### ⚫ XSS — `content/template/listTemplate/search-form.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/search-form.php
+++ b/content/template/listTemplate/search-form.php
@@ -62 +62 @@
+								// FIX: esc_html( $level['CourseLevelId'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<option value="' . intval( $level['CourseLevelId'] ) . '"' . ( ! empty( $_REQUEST['eduadmin-level'] ) && intval( $_REQUEST['eduadmin-level'] ) === $level['CourseLevelId'] ? ' selected="selected"' : '' ) . '>' . esc_html( $level['Name'] ) . '</option>'; // Input var okay.
```

### ⚫ XSS — `content/template/listTemplate/search-form.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/search-form.php
+++ b/content/template/listTemplate/search-form.php
@@ -79 +79 @@
+					       // FIX: esc_html( $_REQUEST['searchCourses'] )   /* or esc_attr / wp_kses_post depending on context */
 					       placeholder="<?php echo esc_attr_x( 'Search courses', 'frontend', 'eduadmin-booking' ); ?>"<?php if ( isset( $_REQUEST['searchCourses'] ) ) { // Input var okay.
```

### ⚫ XSS — `content/template/listTemplate/search-form.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/search-form.php
+++ b/content/template/listTemplate/search-form.php
@@ -80 +80 @@
+						// FIX: esc_html( $_REQUEST['searchCourses'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['searchCourses'] ) ) ) . '"'; // Input var okay.
```

### ⚫ XSS — `content/template/listTemplate/search/region.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/listTemplate/search/region.php
+++ b/content/template/listTemplate/search/region.php
@@ -17 +17 @@
+	// FIX: esc_html( $_REQUEST['edu-region'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="edu-regionbutton neutral-btn<?php echo( ! empty( $_REQUEST['edu-region'] ) && sanitize_text_field( $_REQUEST['edu-region'] ) === make_slugs( $re['RegionName'] ) ? " active" : "" ); ?>"
```

### ⚫ XSS — `content/template/myPagesTemplate/login-page.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/myPagesTemplate/login-page.php
+++ b/content/template/myPagesTemplate/login-page.php
@@ -12 +12 @@
+			// FIX: esc_html( $redirect_url )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="eduReturnUrl" value="<?php echo esc_attr( $redirect_url ); ?>" />
```

### ⚫ XSS — `content/template/myPagesTemplate/login-page.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/myPagesTemplate/login-page.php
+++ b/content/template/myPagesTemplate/login-page.php
@@ -41 +41 @@
+						       // FIX: esc_html( $_POST['eduadminloginEmail'] )   /* or esc_attr / wp_kses_post depending on context */
 						       value="<?php echo esc_attr( ! empty( $_POST['eduadminloginEmail'] ) ? sanitize_text_field( $_POST['eduadminloginEmail'] ) : '' ); ?>" />
```

### ⚫ XSS — `content/template/programme/book.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/programme/book.php
+++ b/content/template/programme/book.php
@@ -77 +77 @@
+		     // FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		     data-eventid="<?php echo( isset( $_REQUEST['id'] ) ? esc_attr( sanitize_text_field( $_REQUEST['id'] ) ) : '' ); ?>">
```

### ⚫ XSS — `content/template/programme/book.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/programme/book.php
+++ b/content/template/programme/book.php
@@ -80 +80 @@
+				// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="edu-programme-start" value="<?php echo intval( $_REQUEST['id'] ); ?>" />
```

### ⚫ XSS — `content/template/programme/book.php:404` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/programme/book.php
+++ b/content/template/programme/book.php
@@ -404 +404 @@
+								       // FIX: esc_html( $_POST['purchaseOrderNumber'] )   /* or esc_attr / wp_kses_post depending on context */
 								       value="<?php echo esc_attr( ! empty( $_POST['purchaseOrderNumber'] ) ? $_POST['purchaseOrderNumber'] : '' ); ?>" />
```

### ⚫ XSS — `content/template/programme/detail.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/content/template/programme/detail.php
+++ b/content/template/programme/detail.php
@@ -9 +9 @@
+	     // FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 	     data-eventid="<?php echo( isset( $_REQUEST['id'] ) ? esc_attr( sanitize_text_field( $_REQUEST['id'] ) ) : '' ); ?>">
```

### ⚫ XSS — `includes/edu-ajax-functions.php:626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edu-ajax-functions.php
+++ b/includes/edu-ajax-functions.php
@@ -626 +626 @@
+		// FIX: esc_html( $group_by_city )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="eventShowMore"><a class="neutral-btn" href="javascript://" onclick="eduDetailView.ShowAllEvents(\'eduev' . esc_attr( $group_by_city ? '-' . $last_city : '' ) . '\', this);">' . esc_html_x( 'Show all events', 'frontend', 'eduadmin-booking' ) . '</a></div>';
```

### ⚫ XSS — `content/template/listTemplate/search-form.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          eduadmin-booking
Version:         5.4.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 27
Root Cause:      echo "<link rel=\"canonical\" href=\"" . get_home_url() . $_SERVER['REQUEST_URI'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
