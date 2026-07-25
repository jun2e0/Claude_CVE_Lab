# Vulnerability Scan Report — `geo-my-wp` v4.5.5.3

- Generated: 2026-07-25 01:44:08Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `9e1cc5783158b861ae314db79f56a61008038a59f33490754f0ba4c1cff7c84a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/gmw-deprecated-functions.php:2339` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/gmw-deprecated-functions.php
+++ b/includes/gmw-deprecated-functions.php
@@ -2339 +2339 @@
+	                    // FIX: esc_html( $userLocationOk )   /* or esc_attr / wp_kses_post depending on context */
 	                    if ( '<?php echo $userLocationOk; ?>' == true && '<?php echo $ul_marker; ?>' == 1  ) {
```

### 🟢 SQLI — `includes/class-gmw-forms-helper.php:1079` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $form_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/class-gmw-forms-helper.php
+++ b/includes/class-gmw-forms-helper.php
@@ -1079 +1079 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $form )   /* never interpolate raw */
 $form = $wpdb->get_row(
```

### 🟢 DESERIALIZE — `includes/class-gmw-forms-helper.php:1090` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $form_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-gmw-forms-helper.php
+++ b/includes/class-gmw-forms-helper.php
@@ -1090 +1090 @@
+// FIX: json_decode($form['data']) OR unserialize($form['data'], ['allowed_classes' => false])
 if ( empty( $form['data'] ) || ! is_array( maybe_unserialize( $form['data'] ) ) ) {
```

### 🟢 DESERIALIZE — `includes/class-gmw-forms-helper.php:1094` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $form_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-gmw-forms-helper.php
+++ b/includes/class-gmw-forms-helper.php
@@ -1094 +1094 @@
+// FIX: json_decode($form_data) OR unserialize($form_data, ['allowed_classes' => false])
 $form_data = maybe_unserialize( $form['data'] );
```

### 🟢 DESERIALIZE — `includes/class-gmw-location-meta.php:442` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $location_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-gmw-location-meta.php
+++ b/includes/class-gmw-location-meta.php
@@ -442 +442 @@
+// FIX: json_decode($output[ $value->meta_key ]) OR unserialize($output[ $value->meta_key ], ['allowed_classes' => false])
 $output[ $value->meta_key ] = maybe_unserialize( $value->meta_value ); // phpcs:ignore: slow query ok.
```

### 🟢 SQLI — `includes/class-gmw-location.php:581` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $location_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/class-gmw-location.php
+++ b/includes/class-gmw-location.php
@@ -581 +581 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $location )   /* never interpolate raw */
 $location = $wpdb->get_row(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/pages/class-gmw-form-editor.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gmw_update_admin_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_update_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-gmw-forms-table.php:380` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-gmw-forms-table.php
+++ b/includes/admin/class-gmw-forms-table.php
@@ -380 +380 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['orderby'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, CSRF ok.
```

### ⚫ XSS — `includes/admin/class-gmw-forms-table.php:383` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-gmw-forms-table.php
+++ b/includes/admin/class-gmw-forms-table.php
@@ -383 +383 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, CSRF ok.
```

### ⚫ XSS — `includes/admin/class-gmw-forms-table.php:387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-gmw-forms-table.php
+++ b/includes/admin/class-gmw-forms-table.php
@@ -387 +387 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['detached'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, CSRF ok.
```

### ⚫ XSS — `includes/admin/gmw-admin-functions.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/gmw-admin-functions.php
+++ b/includes/admin/gmw-admin-functions.php
@@ -175 +175 @@
+					// FIX: esc_html( $icon )   /* or esc_attr / wp_kses_post depending on context */
 					class="gmw-admin-pages-menu-item <?php echo esc_attr( $icon ); ?> <?php echo esc_attr( $active ); ?>"
```

### ⚫ XSS — `includes/admin/pages/class-gmw-settings.php:908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/class-gmw-settings.php
+++ b/includes/admin/pages/class-gmw-settings.php
@@ -908 +908 @@
+			// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 			echo gmw_get_admin_settings_field( $options, esc_attr( $name_attr ), $value ); // phpcs:ignore: XSS ok.
```

### ⚫ XSS — `includes/admin/pages/tools/tabs/cache.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/tools/tabs/cache.php
+++ b/includes/admin/pages/tools/tabs/cache.php
@@ -157 +157 @@
+							// FIX: esc_html( $_GET['count'] )   /* or esc_attr / wp_kses_post depending on context */
 							<p style="color: green;"><?php echo esc_html( sanitize_text_field( wp_unslash( $_GET['count'] ) ) ); ?> <?php echo esc_html__( 'transients deleted', 'geo-my-wp' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, CSRF ok. ?></p>
```

---

```
======================================
Round Summary

Target:          geo-my-wp
Version:         4.5.5.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 6
Root Cause:      if ( '<?php echo $userLocationOk; ?>' == true && '<?php echo $ul_marker; ?>' == 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
