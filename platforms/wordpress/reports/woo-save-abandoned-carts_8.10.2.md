# Vulnerability Scan Report — `woo-save-abandoned-carts` v8.10.2

- Generated: 2026-08-03 06:45:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0abb6ef6574d8c1d4974a33e63e4880bc5dc520463f2806ae3447d7217aa572c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 21 |

> Knowledge base has 21 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `includes/class-cartbounty-wordpress.php:1022` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-cartbounty-wordpress.php
+++ b/includes/class-cartbounty-wordpress.php
@@ -1022 +1022 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('cartbounty_automation_steps', $steps);
```

### ⚫ OPTIONS_WRITE — `includes/class-cartbounty-activator.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-cartbounty-activator.php
+++ b/includes/class-cartbounty-activator.php
@@ -124 +124 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'cartbounty_automation_steps', $wordpress_steps );
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:477` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -477 +477 @@
+											// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="hidden" name="cartbounty_report_period" value="<?php echo $nonce; ?>">
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:641` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -641 +641 @@
+													// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 													<?php echo $this->get_connection( $item['connected'], true, $tab ); ?>
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -678 +678 @@
+													// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 													<?php echo $this->get_connection( $item['connected'], true, $tab ); ?>
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:1192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -1192 +1192 @@
+		// FIX: esc_html( $option )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<label for="' . $option . $step_nr . '">' . $data['name'] . '</label>';
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:1193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -1193 +1193 @@
+		// FIX: esc_html( $option )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<select id="' . $option . $step_nr . '" class="cartbounty-select" name="' . $option . $step_array . $storage_array .'" autocomplete="off" ' . $this->disable_field() . '>';
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:5109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -5109 +5109 @@
+								// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 								<?php echo $this->get_connection( $item['connected'], true, $section ); ?>
```

### ⚫ OPTIONS_WRITE — `admin/class-cartbounty-admin.php:5520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -5520 +5520 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $id, $data, false );
```

### ⚫ XSS — `includes/class-cartbounty-wordpress.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-cartbounty-wordpress.php
+++ b/includes/class-cartbounty-wordpress.php
@@ -417 +417 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->get_selected_template( $cart, $step_nr, $test, $preview_data );
```

### ⚫ OPTIONS_WRITE — `includes/class-cartbounty-wordpress.php:1126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-cartbounty-wordpress.php
+++ b/includes/class-cartbounty-wordpress.php
@@ -1126 +1126 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option, $steps );
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -603 +603 @@
+							// FIX: esc_html( $cart_status )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="cart-status" value="<?php echo esc_attr( $cart_status ); ?>">
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:604` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -604 +604 @@
+							// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>"/>
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:605` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -605 +605 @@
+							// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="tab" value="<?php echo esc_attr( $tab ); ?>"/>
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:1005` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -1005 +1005 @@
+			// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<a class='cartbounty-tab nav-tab$class' href='". esc_url( "?page=". esc_html( CARTBOUNTY ) ."&tab=$tab" ) ."'>". $this->get_icon( $tab, $current, false, false ) ."<span class='cartbounty-tab-name'>". esc_html( $name ) ."</span></a>";
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:1152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -1152 +1152 @@
+	    	// FIX: esc_html( $availability_class )   /* or esc_attr / wp_kses_post depending on context */
 	    	echo "<li class='". esc_attr( $availability_class ) ."'><a href='". esc_url( $link ) ."' title='". esc_attr( $section['name'] ). "' class='". esc_attr( $class ) ."'>". $this->get_icon( $key, $active_section, true, false) ." <span class='cartbounty-section-name'>". esc_html( $section['name'] ). "</span>". $this->get_connection( $section['connected'], $text = false, false ) ."</a></li>";
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -1158 +1158 @@
+    		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
     		echo "<option value='". esc_url( "?page=". esc_html( CARTBOUNTY ) ."&tab=$tab" ) ."'>". esc_html( $all_title ) ."</option>";
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:1162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -1162 +1162 @@
+	    			// FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
 	    			echo "<option value='". esc_url( $link ) ."' ". selected( $active_section, $key, false ) .">". esc_html( $section['name'] ). "</option>";
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:1195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -1195 +1195 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="' . esc_attr( $key ) . '" ' . selected( $data['selected'], $key, false ) . '>' . esc_html( $milliseconds ) . '</option>';
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:5344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -5344 +5344 @@
+					// FIX: esc_html( $notice_type )   /* or esc_attr / wp_kses_post depending on context */
 					<button type="button" class='button cartbounty-button cartbounty-notice-done cartbounty-close-notice' data-operation='submitted' data-type='<?php echo $notice_type; ?>' data-nonce='<?php echo esc_attr( $nonce ); ?>'><?php echo $done_label; ?></button>
```

### ⚫ XSS — `admin/class-cartbounty-admin.php:5347` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-cartbounty-admin.php
+++ b/admin/class-cartbounty-admin.php
@@ -5347 +5347 @@
+					// FIX: esc_html( $notice_type )   /* or esc_attr / wp_kses_post depending on context */
 					<button type="button" class='button cartbounty-button cartbounty-close cartbounty-close-notice' data-operation='declined' data-type='<?php echo $notice_type; ?>' data-nonce='<?php echo esc_attr( $nonce ); ?>'><?php echo $close_label; ?></button>
```

---

```
======================================
Round Summary

Target:          woo-save-abandoned-carts
Version:         8.10.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 21
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
