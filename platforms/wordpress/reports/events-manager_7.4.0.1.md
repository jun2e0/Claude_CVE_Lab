# Vulnerability Scan Report — `events-manager` v7.4.0.1

- Generated: 2026-07-24 11:07:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f9e1542922809fa14ffdbc18e99ad72f5672c4e0a264cf74f70c1c72007546ca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 13 |
| 🟢 likely_true_positive_dataflow | 21 |
| 🔵 inconclusive_authgated | 20 |
| ⚪ needs_review | 19 |
| ⚫ likely_false_positive | 30 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/em-ms-options.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/em-ms-options.php
+++ b/admin/em-ms-options.php
@@ -100 +100 @@
+				// FIX: esc_html( $tab_link )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<a href='$tab_link#$tab_key' id='em-menu-$tab_key' class='nav-tab $active_class'>$tab_name</a>";
```

### 🟠 XSS — `admin/em-options.php:561` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -561 +561 @@
+	// FIX: esc_html( $tabs_enabled )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="em-options-page" class="wrap <?php if(empty($tabs_enabled)) echo 'tabs-active' ?>" data-archetype="<?php echo $current_archetype; ?>" data-archetype-mode="<?php echo defined('EM_SETTINGS_ARCHETYPES_MERGED') && EM_SETTINGS_ARCHETYPES_MERGED ? 'merged' : 'single'; ?>">
```

### 🟠 XSS — `admin/em-options.php:592` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -592 +592 @@
+				// FIX: esc_html( $tab_link )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<a href='$tab_link#$tab_key' id='em-menu-$tab_key' class='nav-tab $active_class'>$tab_name</a>";
```

### 🟠 XSS — `admin/em-options.php:664` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -664 +664 @@
+				// FIX: esc_html( $current_archetype )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="_wpnonce" value="<?php echo wp_create_nonce('events-manager-options'); ?>" <?php if ( $current_archetype !== 'all' ) : ?>disabled<?php endif; ?>>
```

### 🟠 XSS — `classes/em-bookings-table.php:391` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $requested_action)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/em-bookings-table.php
+++ b/classes/em-bookings-table.php
@@ -391 +391 @@
+				// FIX: esc_html( $EM_Booking )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<span class="em-icon em-icon-trash em-tooltip" aria-label="'. $EM_Booking->feedback_message .'"></span>';
```

### 🟠 XSS — `classes/em-event-posts-admin.php:171` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/em-event-posts-admin.php
+++ b/classes/em-event-posts-admin.php
@@ -171 +171 @@
+					// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<option value='$key' $selected>$value</option>  ";
```

### 🟠 XSS — `em-actions.php:915` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-actions.php
+++ b/em-actions.php
@@ -915 +915 @@
+	// FIX: esc_html( $_REQUEST['action'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters('em_ajax_'.$_REQUEST['action'], ob_get_clean(), $args);
```

### 🟠 XSS — `em-debug.php:52` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-debug.php
+++ b/em-debug.php
@@ -52 +52 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	function em_debug_notification(){ ?><div class="error"><p><strong><?php echo sprintf(__('You are in Events Manager debug mode. To turn debug mode off, go to the <a href="%s">settings</a> page.','events-manager'), em_add_get_params($_SERVER['REQUEST_URI'], array('dbem_debug_off'=>1))) ?></strong></p></div><?php }
```

### 🟠 XSS — `em-events.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-events.php
+++ b/em-events.php
@@ -95 +95 @@
+				// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 				if( !empty($args['ajax']) ){ echo '<div class="em-search-ajax">'; } //AJAX wrapper open
```

### 🟠 XSS — `em-events.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-events.php
+++ b/em-events.php
@@ -97 +97 @@
+				// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 				if( !empty($args['ajax']) ) echo "</div>"; //AJAX wrapper close
```

### 🟠 XSS — `em-events.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-events.php
+++ b/em-events.php
@@ -101 +101 @@
+				// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 				if( !empty($args['ajax']) ){ echo '<div class="em-search-ajax">'; } //AJAX wrapper open
```

### 🟠 XSS — `em-events.php:103` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-events.php
+++ b/em-events.php
@@ -103 +103 @@
+				// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 				if( !empty($args['ajax']) ) echo "</div>"; //AJAX wrapper close
```

### 🟠 PATH_TRAVERSAL — `em-wpfc.php:200` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches copy with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/em-wpfc.php
+++ b/em-wpfc.php
@@ -200 +200 @@
+					// FIX: sanitize_file_name( basename( $EM_DateTime ) ) + base-dir containment check
 					$EM_DateTime = $EM_Event->start()->copy();
```

### 🟢 HEADER_INJECTION — `classes/api/em-api-rest.php:330` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $result)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/api/em-api-rest.php
+++ b/classes/api/em-api-rest.php
@@ -330 +330 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', $result['pagination']['total'] );
```

### 🟢 PATH_TRAVERSAL — `classes/api/em-api-service.php:1526` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/classes/api/em-api-service.php
+++ b/classes/api/em-api-service.php
@@ -1526 +1526 @@
+// FIX: sanitize_file_name( basename( $tmp_file ) ) + base-dir containment check
 if ( !$tmp_file || file_put_contents( $tmp_file, $bytes ) === false ) {
```

### 🟢 LFI — `classes/em-archetypes.php:701` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $cpt)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/em-archetypes.php
+++ b/classes/em-archetypes.php
@@ -701 +701 @@
+// FIX: use an allowlist; validate_file($cpt) and restrict to a known base dir
 return in_array( $cpt, static::get_cpts( $exclude, $include ) );
```

### 🟢 XSS — `classes/em-events.php:469` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/em-events.php
+++ b/classes/em-events.php
@@ -469 +469 @@
+// FIX: esc_html( $EM_DateTime )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace('#s', $EM_DateTime->i18n($format), $args['header_format']);
```

### 🟢 XSS — `classes/em-events.php:492` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/em-events.php
+++ b/classes/em-events.php
@@ -492 +492 @@
+// FIX: esc_html( $EM_DateTime )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace('#s', $EM_DateTime->i18n($format), $args['header_format']);
```

### 🟢 XSS — `classes/em-events.php:519` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/em-events.php
+++ b/classes/em-events.php
@@ -519 +519 @@
+// FIX: esc_html( $dates_formatted )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace('#s', $dates_formatted, $args['header_format']);
```

### 🟢 XSS — `classes/em-events.php:541` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/em-events.php
+++ b/classes/em-events.php
@@ -541 +541 @@
+// FIX: esc_html( $EM_DateTime )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace('#s', $EM_DateTime->modify($date)->i18n($format), $args['header_format']);
```

### 🟢 XSS — `classes/em-events.php:553` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/em-events.php
+++ b/classes/em-events.php
@@ -553 +553 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo self::get_pagination_links($args, $events_count, 'search_events', $default_args);
```

### 🟢 PATH_TRAVERSAL — `classes/uploads/em-uploads-api.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/uploads/em-uploads-api.php
+++ b/classes/uploads/em-uploads-api.php
@@ -222 +222 @@
+// FIX: sanitize_file_name( basename( $tmp_path ) ) + base-dir containment check
 unlink($tmp_path);
```

### 🟢 LFI — `em-functions.php:660` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $base_args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/em-functions.php
+++ b/em-functions.php
@@ -660 +660 @@
+// FIX: use an allowlist; validate_file($search_args['categories_include']) and restrict to a known base dir
 $search_args['categories_include'] = em_get_option('dbem_search_form_categories_include'); // include/exclude filters of categories to show
```

### 🟢 LFI — `em-functions.php:670` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $base_args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/em-functions.php
+++ b/em-functions.php
@@ -670 +670 @@
+// FIX: use an allowlist; validate_file($search_args['tags_include']) and restrict to a known base dir
 $search_args['tags_include'] = em_get_option('dbem_search_form_tags_include'); // include/exclude filters of tags to show
```

### 🟢 XSS — `em-functions.php:995` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args/$view)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-functions.php
+++ b/em-functions.php
@@ -995 +995 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo EM_Calendar::output( $args );
```

### 🟢 XSS — `em-shortcode.php:220` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-shortcode.php
+++ b/em-shortcode.php
@@ -220 +220 @@
+// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 if( !empty($args['ajax']) ){ echo '<div class="em-search-ajax">'; } //open AJAX wrapper
```

### 🟢 XSS — `em-shortcode.php:262` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-shortcode.php
+++ b/em-shortcode.php
@@ -262 +262 @@
+// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 if( !empty($args['ajax']) ){ echo '<div class="em-search-ajax">'; } //open AJAX wrapper
```

### 🟢 XSS — `em-template-tags.php:183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -183 +183 @@
+// FIX: esc_html( $archetype )   /* or esc_attr / wp_kses_post depending on context */
 if( em_get_option('dbem_css_editors', $archetype) ) echo '<div class="css-event-form">';
```

### 🟢 XSS — `em-template-tags.php:207` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -207 +207 @@
+// FIX: esc_html( $archetype )   /* or esc_attr / wp_kses_post depending on context */
 if( em_get_option('dbem_css_editors', $archetype) ) echo '</div>';
```

### 🟢 XSS — `em-template-tags.php:237` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -237 +237 @@
+// FIX: esc_html( $archetype )   /* or esc_attr / wp_kses_post depending on context */
 if( em_get_option('dbem_css_editors', $archetype) ) echo '<div class="css-events-admin">';
```

### 🟢 XSS — `em-template-tags.php:424` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -424 +424 @@
+// FIX: esc_html( $archetype )   /* or esc_attr / wp_kses_post depending on context */
 if( em_get_option('dbem_css_editors', $archetype) ) echo '<div class="css-locations-admin">';
```

### 🟢 LFI — `events-manager.php:488` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $template_name/$the_args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/events-manager.php
+++ b/events-manager.php
@@ -488 +488 @@
+// FIX: use an allowlist; validate_file($located) and restrict to a known base dir
 include($located);
```

### 🟢 XSS — `widgets/em-calendar.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/widgets/em-calendar.php
+++ b/widgets/em-calendar.php
@@ -49 +49 @@
+// FIX: esc_html( $instance['title'] )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('widget_title',$instance['title'], $instance, $this->id_base);
```

### 🟢 XSS — `widgets/em-calendar.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/widgets/em-calendar.php
+++ b/widgets/em-calendar.php
@@ -63 +63 @@
+// FIX: esc_html( $instance )   /* or esc_attr / wp_kses_post depending on context */
 echo EM_Calendar::output(apply_filters('em_widget_calendar_get_args',$instance));
```

### 🔵 LFI — `admin/em-options.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -229 +229 @@
+			// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 			$settings = file_get_contents($_FILES['import_settings_file']['tmp_name']);
```

### 🔵 RCE — `admin/em-options.php:463` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -463 +463 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 		$return = call_user_func("EM_Formats::".$_REQUEST['option_name'], '');
```

### 🔵 XSS — `admin/em-options.php:464` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -464 +464 @@
+		// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 		echo $return;
```

### 🔵 XSS — `classes/em-admin-notices.php:167` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/em-admin-notices.php
+++ b/classes/em-admin-notices.php
@@ -167 +167 @@
+		// FIX: esc_html( $_REQUEST['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( empty($_REQUEST['nonce']) || !wp_verify_nonce($_REQUEST['nonce'], $_REQUEST['action'].$_REQUEST['notice'].get_current_user_id() ) ) die('Invalid Nonce');
```

### 🔵 XSS — `classes/em-admin-notices.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/em-admin-notices.php
+++ b/classes/em-admin-notices.php
@@ -188 +188 @@
+		// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 		echo !empty($result) ? 'Thou art dismissed!' : 'Thou shall not pass!';
```

### 🔵 FILE_UPLOAD — `classes/uploads/em-uploads-api.php:178` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/uploads/em-uploads-api.php
+++ b/classes/uploads/em-uploads-api.php
@@ -178 +178 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( !move_uploaded_file( $file['tmp_name'], $file['tmp_name'] . Uploader::$temp_suffix ) ) {
```

### 🔵 XSS — `em-actions.php:73` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/em-actions.php
+++ b/em-actions.php
@@ -73 +73 @@
+			// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 			echo EM_Calendar::output( $_REQUEST, false );
```

### 🔵 XSS — `em-actions.php:84` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/em-actions.php
+++ b/em-actions.php
@@ -84 +84 @@
+						// FIX: esc_html( $EM_Event )   /* or esc_attr / wp_kses_post depending on context */
 						echo $EM_Event->output_booking_form();
```

### 🔵 XSS — `em-actions.php:133` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/em-actions.php
+++ b/em-actions.php
@@ -133 +133 @@
+			// FIX: esc_html( $_REQUEST['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
 			if( !wp_verify_nonce($_REQUEST['_wpnonce'], 'wpnonce_event_save') ) exit('Trying to perform an illegal action.');
```

### 🔵 XSS — `em-actions.php:665` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/em-actions.php
+++ b/em-actions.php
@@ -665 +665 @@
+				// FIX: esc_html( $EM_Booking )   /* or esc_attr / wp_kses_post depending on context */
 				echo $EM_Booking->output_intent_html();
```

### 🔵 XSS — `em-functions.php:314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/em-functions.php
+++ b/em-functions.php
@@ -314 +314 @@
+		// FIX: esc_html( $_REQUEST[$nonce_name] )   /* or esc_attr / wp_kses_post depending on context */
 		if( !wp_verify_nonce( $_REQUEST[$nonce_name] ?? '', $action) ) exit( __('Trying to perform an illegal action.','events-manager') );
```

### 🔵 LFI — `em-template-tags.php:261` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -261 +261 @@
+			// FIX: use an allowlist; validate_file($args_views['pending']) and restrict to a known base dir
 			$args_views['pending'] = array_merge($args, array('status'=>0, 'scope' => 'all', 'recurring'=>'include'));
```

### 🔵 LFI — `em-template-tags.php:262` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -262 +262 @@
+			// FIX: use an allowlist; validate_file($args_views['draft']) and restrict to a known base dir
 			$args_views['draft'] = array_merge($args, array('status'=>null, 'scope' => 'all', 'recurring'=>'include'));
```

### 🔵 XSS — `templates/tables/events.php:21` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -21 +21 @@
+			// FIX: esc_html( $show_add_new )   /* or esc_attr / wp_kses_post depending on context */
 			if(!empty($show_add_new) && current_user_can('edit_events')) echo '<a class="em-button button add-new-h2" href="'.em_add_get_params($_SERVER['REQUEST_URI'],array('action'=>'edit','scope'=>null,'status'=>null,'event_id'=>null, 'success'=>null)).'">'.__('Add New','events-manager').'</a>';
```

### 🔵 XSS — `templates/tables/events.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -25 +25 @@
+				// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 				<a href='<?php echo add_query_arg('view', 'future', $url); ?>' <?php echo ( !isset($_GET['view']) ) ? 'class="current"':''; ?>><?php _e ( 'Upcoming', 'events-manager'); ?> <span class="count">(<?php echo $future_count; ?>)</span></a> &nbsp;|&nbsp;
```

### 🔵 XSS — `templates/tables/events.php:27` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -27 +27 @@
+				// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 				<a href='<?php echo add_query_arg('view', 'pending', $url); ?>' <?php echo ( isset($_GET['view']) && $_GET['view'] == 'pending' ) ? 'class="current"':''; ?>><?php _e ( 'Pending', 'events-manager'); ?> <span class="count">(<?php echo $pending_count; ?>)</span></a> &nbsp;|&nbsp;
```

### 🔵 XSS — `templates/tables/events.php:30` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -30 +30 @@
+				// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 				<a href='<?php echo add_query_arg('view', 'draft', $url); ?>' <?php echo ( isset($_GET['view']) && $_GET['view'] == 'draft' ) ? 'class="current"':''; ?>><?php _e ( 'Draft', 'events-manager'); ?> <span class="count">(<?php echo $draft_count; ?>)</span></a> &nbsp;|
```

### 🔵 XSS — `templates/tables/events.php:32` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -32 +32 @@
+				// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 				<a href='<?php echo add_query_arg('view', 'past', $url); ?>' <?php echo ( isset($_GET['view']) && $_GET['view'] == 'past' ) ? 'class="current"':''; ?>><?php _e ( 'Past Events', 'events-manager'); ?> <span class="count">(<?php echo $past_count; ?>)</span></a>
```

### 🔵 XSS — `templates/tables/locations.php:23` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/tables/locations.php
+++ b/templates/tables/locations.php
@@ -23 +23 @@
+		// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 		<a href='<?php echo add_query_arg(array('view'=>null, 'pno'=>null), $url); ?>' <?php echo ( empty($_REQUEST['view']) ) ? 'class="current"':''; ?>><?php echo sprintf( __( 'My %s', 'events-manager'), __('Locations','events-manager')); ?> <span class="count">(<?php echo $locations_mine_count; ?>)</span></a>
```

### 🔵 XSS — `templates/tables/locations.php:26` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/tables/locations.php
+++ b/templates/tables/locations.php
@@ -26 +26 @@
+		// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 		<a href='<?php echo add_query_arg(array('view'=>'others', 'pno'=>null), $url); ?>' <?php echo ( !empty($_REQUEST['view']) && $_REQUEST['view'] == 'others' ) ? 'class="current"':''; ?>><?php echo sprintf( __( 'All %s', 'events-manager'), __('Locations','events-manager')); ?><span class="count">(<?php echo $locations_all_count; ?>)</span></a>
```

### ⚪ XSS — `buddypress/screens/my-events.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/buddypress/screens/my-events.php
+++ b/buddypress/screens/my-events.php
@@ -47 +47 @@
+			// FIX: esc_html( $EM_Event )   /* or esc_attr / wp_kses_post depending on context */
 			echo __( "Reschedule Events", 'events-manager')." '{$EM_Event->event_name}'";
```

### ⚪ XSS — `buddypress/screens/my-events.php:49` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/buddypress/screens/my-events.php
+++ b/buddypress/screens/my-events.php
@@ -49 +49 @@
+			// FIX: esc_html( $EM_Event )   /* or esc_attr / wp_kses_post depending on context */
 			echo __( "Edit Event", 'events-manager') . " '" . $EM_Event->event_name . "'";
```

### ⚪ XSS — `classes/em-bookings-table.php:1277` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/em-bookings-table.php
+++ b/classes/em-bookings-table.php
@@ -1277 +1277 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<?php echo $this->output_action_links( $this->get_booking_actions($EM_Booking) ); ?>
```

### ⚪ XSS — `classes/em-list-table.php:694` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/em-list-table.php
+++ b/classes/em-list-table.php
@@ -694 +694 @@
+					// FIX: esc_html( $is_frontend )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="is_public" value="<?php echo ( static::$is_frontend ) ? 1:0; ?>">
```

### ⚪ PATH_TRAVERSAL — `classes/uploads/em-uploads-api.php:45` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/uploads/em-uploads-api.php
+++ b/classes/uploads/em-uploads-api.php
@@ -45 +45 @@
+				// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 				unlink($file);
```

### ⚪ XSS — `em-template-tags.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -31 +31 @@
+		// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( !empty($args['ajax']) ){ echo '<div class="em-search-ajax">'; } //open AJAX wrapper
```

### ⚪ XSS — `em-template-tags.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -33 +33 @@
+		// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( !empty($args['ajax']) ) echo "</div>"; //close AJAX wrapper
```

### ⚪ XSS — `em-template-tags.php:45` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -45 +45 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 function em_events( $args = array() ){ echo em_get_events($args); }
```

### ⚪ XSS — `em-template-tags.php:63` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -63 +63 @@
+		// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( !empty($args['ajax']) ){ echo '<div class="em-search-ajax">'; } //open AJAX wrapper
```

### ⚪ XSS — `em-template-tags.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -65 +65 @@
+		// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( !empty($args['ajax']) ) echo "</div>"; //close AJAX wrapper
```

### ⚪ XSS — `em-template-tags.php:78` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -78 +78 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 function em_locations( $args = array() ){ echo em_get_locations($args); }
```

### ⚪ XSS — `em-template-tags.php:98` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -98 +98 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 function em_calendar( $args = array() ){ echo em_get_calendar($args); }
```

### ⚪ XSS — `em-template-tags.php:117` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -117 +117 @@
+		// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( !empty($args['ajax']) ){ echo '<div class="em-search-ajax">'; } //open AJAX wrapper
```

### ⚪ XSS — `em-template-tags.php:119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -119 +119 @@
+		// FIX: esc_html( $args['ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( !empty($args['ajax']) ) echo "</div>"; //close AJAX wrapper
```

### ⚪ XSS — `em-template-tags.php:134` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-template-tags.php
+++ b/em-template-tags.php
@@ -134 +134 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 function em_events_list_grouped( $args = array() ){ echo em_get_events_list_grouped($args); }
```

### ⚪ PATH_TRAVERSAL — `em-wpfc.php:213` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/em-wpfc.php
+++ b/em-wpfc.php
@@ -213 +213 @@
+						// FIX: sanitize_file_name( basename( $end_date ) ) + base-dir containment check
 						$end_date = $EM_Event->end()->copy()->add('P1D')->format('Y-m-d\T00:00:00'); //on all day events the end date/time is next day of end date at 00:00:00 - see end attribute on http://fullcalendar.io/docs/event_data/Event_Object/
```

### ⚪ XSS — `templates/forms/event/bookings.php:161` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/forms/event/bookings.php
+++ b/templates/forms/event/bookings.php
@@ -161 +161 @@
+			    // FIX: esc_html( $_REQUEST['recreate_tickets'] )   /* or esc_attr / wp_kses_post depending on context */
 			    <button class="button-secondary button em-reschedule-cancel<?php if( empty($_REQUEST['recreate_tickets']) ) echo ' reschedule-hidden'; ?>" data-target=".em-tickets-form">
```

### ⚪ XSS — `templates/forms/event/bookings.php:164` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/forms/event/bookings.php
+++ b/templates/forms/event/bookings.php
@@ -164 +164 @@
+			    // FIX: esc_html( $_REQUEST['recreate_tickets'] )   /* or esc_attr / wp_kses_post depending on context */
 			    <button class="em-reschedule-trigger button button-secondary<?php if( !empty($_REQUEST['recreate_tickets']) ) echo ' reschedule-hidden'; ?>" data-target=".em-tickets-form">
```

### ⚪ XSS — `templates/templates/my-bookings.php:104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/templates/my-bookings.php
+++ b/templates/templates/my-bookings.php
@@ -104 +104 @@
+														// FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
 														<?php echo $link; ?>
```

## Cross-verified false positives

### ⚫ LFI — `admin/em-options.php:615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -615 +615 @@
+        			// FIX: use an allowlist; validate_file($_REQUEST['em_tab']) and restrict to a known base dir
         			if( $_REQUEST['em_tab'] == 'pages' ) include('settings/tabs/pages.php');
```

### ⚫ LFI — `admin/em-options.php:616` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -616 +616 @@
+        			// FIX: use an allowlist; validate_file($_REQUEST['em_tab']) and restrict to a known base dir
         			if( $_REQUEST['em_tab'] == 'formats' ) include('settings/tabs/formats.php');
```

### ⚫ LFI — `admin/em-options.php:620` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -620 +620 @@
+        			// FIX: use an allowlist; validate_file($_REQUEST['em_tab']) and restrict to a known base dir
         			if( $_REQUEST['em_tab'] == 'emails' ) include('settings/tabs/emails.php');
```

### ⚫ XSS — `admin/dashboard.php:1006` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/dashboard.php
+++ b/admin/dashboard.php
@@ -1006 +1006 @@
+										// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 										<option value="<?php echo esc_attr($status); ?>" <?php self::selected($status_arg, (string) $status); ?>><?php echo esc_html($label); ?></option>
```

### ⚫ XSS — `admin/em-admin.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/em-admin.php
+++ b/admin/em-admin.php
@@ -154 +154 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<p><?php echo sprintf ( __( 'Uh Oh! For some reason WordPress could not create an events page for you (or you just deleted it). Not to worry though, all you have to do is create an empty page, name it whatever you want, and select it as your events page in your <a href="%s">settings page</a>. Sorry for the extra step! If you know what you are doing, you may have done this on purpose, if so <a href="%s">ignore this message</a>', 'events-manager'), EM_ADMIN_URL .'&amp;page=events-manager-options', esc_url($_SERVER['REQUEST_URI'].$dismiss_link_joiner.'em_dismiss_events_page='.wp_create_nonce('em_dismiss_notice')) ); ?></p>
```

### ⚫ XSS — `admin/em-admin.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/em-admin.php
+++ b/admin/em-admin.php
@@ -166 +166 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<p><?php echo sprintf(__('MultiSite options have moved <a href="%s">here</a>. <a href="%s">Dismiss message</a>','events-manager'),admin_url().'network/admin.php?page=events-manager-options', esc_url($_SERVER['REQUEST_URI'].'&amp;disable_dbem_ms_update_nag='.wp_create_nonce('em_dismiss_notice'))); ?></p>
```

### ⚫ XSS — `admin/em-options.php:623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/em-options.php
+++ b/admin/em-options.php
@@ -623 +623 @@
+						// FIX: esc_html( $_REQUEST['em_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="em-menu-<?php echo esc_attr($_REQUEST['em_tab']) ?> em-menu-group">
```

### ⚫ XSS — `classes/em-bookings-table.php:1087` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/em-bookings-table.php
+++ b/classes/em-bookings-table.php
@@ -1087 +1087 @@
+								// FIX: esc_html( $ticket_id )   /* or esc_attr / wp_kses_post depending on context */
 								<a class="em-bookings-table-col-tooltip-ticket" href="<?php echo esc_url(add_query_arg('ticket_id', $ticket_id, $EM_Booking->get_event()->get_bookings_url())); ?>" target="_blank">
```

### ⚫ XSS — `classes/em-bookings-table.php:1186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/em-bookings-table.php
+++ b/classes/em-bookings-table.php
@@ -1186 +1186 @@
+								// FIX: esc_html( $ticket_id )   /* or esc_attr / wp_kses_post depending on context */
 								<a class="em-bookings-table-col-tooltip-ticket" href="<?php echo esc_url( add_query_arg('ticket_id', $ticket_id, $EM_Booking->get_event()->get_bookings_url())); ?>" target="_blank"><?php echo esc_html($attendee_data['label']); ?></a>
```

### ⚫ XSS — `classes/em-bookings-table.php:1279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/em-bookings-table.php
+++ b/classes/em-bookings-table.php
@@ -1279 +1279 @@
+		// FIX: esc_html( $EM_Booking )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="em-icon em-icon-edit em-tooltip" href="<?php echo esc_url($EM_Booking->get_admin_url()); ?>" aria-label="<?php esc_attr_e('Edit/View', 'events-manager'); ?>"></a>
```

### ⚫ XSS — `classes/em-event-posts-admin.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/em-event-posts-admin.php
+++ b/classes/em-event-posts-admin.php
@@ -186 +186 @@
+            	// FIX: esc_html( $_REQUEST['author'] )   /* or esc_attr / wp_kses_post depending on context */
             	<input type="hidden" name="author" value="<?php echo esc_attr($_REQUEST['author']); ?>" >
```

### ⚫ XSS — `classes/em-list-table.php:699` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/em-list-table.php
+++ b/classes/em-list-table.php
@@ -699 +699 @@
+					// FIX: esc_html( $_REQUEST['cols'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="cols" value="<?php if ( !empty($_REQUEST['cols']) ) echo esc_attr(implode(',', $this->cols)); ?>">
```

### ⚫ XSS — `em-actions.php:675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/em-actions.php
+++ b/em-actions.php
@@ -675 +675 @@
+			// FIX: esc_html( $_REQUEST['action'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo EM_Object::json_encode(apply_filters('em_action_'.$_REQUEST['action'], $return, $EM_Booking));
```

### ⚫ XSS — `em-actions.php:680` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/em-actions.php
+++ b/em-actions.php
@@ -680 +680 @@
+			// FIX: esc_html( $_REQUEST['action'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo EM_Object::json_encode(apply_filters('em_action_'.$_REQUEST['action'], $return, $EM_Booking));
```

### ⚫ XSS — `em-actions.php:689` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/em-actions.php
+++ b/em-actions.php
@@ -689 +689 @@
+			// FIX: esc_html( $_REQUEST['action'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo EM_Object::json_encode(apply_filters('em_action_'.$_REQUEST['action'], $return, $EM_Booking));
```

### ⚫ XSS — `em-wpfc.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/em-wpfc.php
+++ b/em-wpfc.php
@@ -78 +78 @@
+					 // FIX: esc_html( $_REQUEST['region'] )   /* or esc_attr / wp_kses_post depending on context */
 					 <option <?php echo (!empty($_REQUEST['region']) && $_REQUEST['region'] == $state[0]) ? 'selected="selected"':''; ?>><?php echo esc_html($state[0]); ?></option>
```

### ⚫ XSS — `em-wpfc.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/em-wpfc.php
+++ b/em-wpfc.php
@@ -97 +97 @@
+					 // FIX: esc_html( $_REQUEST['state'] )   /* or esc_attr / wp_kses_post depending on context */
 					 <option <?php echo (!empty($_REQUEST['state']) && $_REQUEST['state'] == $state[0]) ? 'selected="selected"':''; ?>><?php echo esc_html($state[0]); ?></option>
```

### ⚫ XSS — `em-wpfc.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/em-wpfc.php
+++ b/em-wpfc.php
@@ -117 +117 @@
+					 // FIX: esc_html( $_REQUEST['town'] )   /* or esc_attr / wp_kses_post depending on context */
 					 <option <?php echo (!empty($_REQUEST['town']) && $_REQUEST['town'] == $town[0]) ? 'selected="selected"':''; ?>><?php echo esc_html($town[0]); ?></option>
```

### ⚫ SQLI — `multilingual/em-ml.php:215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multilingual/em-ml.php
+++ b/multilingual/em-ml.php
@@ -215 +215 @@
+				    // FIX: $wpdb->prepare( "... WHERE col = %s", $current_language_post_id )   /* never interpolate raw */
 				    $current_language_post_id = $wpdb->get_var( $wpdb->prepare($sql, $parent_id, EM_ML::$current_language ));
```

### ⚫ XSS — `templates/forms/bookingform/booking-fields.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/forms/bookingform/booking-fields.php
+++ b/templates/forms/bookingform/booking-fields.php
@@ -13 +13 @@
+		// FIX: esc_html( $_REQUEST['user_name'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="user_name" id="user_name" class="input" value="<?php if(!empty($_REQUEST['user_name'])) echo esc_attr($_REQUEST['user_name']); ?>" />
```

### ⚫ XSS — `templates/forms/bookingform/booking-fields.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/forms/bookingform/booking-fields.php
+++ b/templates/forms/bookingform/booking-fields.php
@@ -17 +17 @@
+		// FIX: esc_html( $_REQUEST['dbem_phone'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="tel" name="dbem_phone" id="dbem_phone" class="input em-phone-intl" value="<?php if(!empty($_REQUEST['dbem_phone'])) echo esc_attr($_REQUEST['dbem_phone']); ?>" />
```

### ⚫ XSS — `templates/forms/bookingform/booking-fields.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/forms/bookingform/booking-fields.php
+++ b/templates/forms/bookingform/booking-fields.php
@@ -21 +21 @@
+		// FIX: esc_html( $_REQUEST['user_email'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="user_email" id="user_email" class="input" value="<?php if(!empty($_REQUEST['user_email'])) echo esc_attr($_REQUEST['user_email']); ?>"  />
```

### ⚫ XSS — `templates/forms/bookingform/booking-fields.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/forms/bookingform/booking-fields.php
+++ b/templates/forms/bookingform/booking-fields.php
@@ -27 +27 @@
+	// FIX: esc_html( $_REQUEST['booking_comment'] )   /* or esc_attr / wp_kses_post depending on context */
 	<textarea name='booking_comment' rows="2" cols="20"><?php echo !empty($_REQUEST['booking_comment']) ? esc_attr($_REQUEST['booking_comment']):'' ?></textarea>
```

### ⚫ XSS — `templates/forms/bookingform/login.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/forms/bookingform/login.php
+++ b/templates/forms/bookingform/login.php
@@ -26 +26 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>#em-event-booking-form">
```

### ⚫ XSS — `templates/forms/event-editor.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/forms/event-editor.php
+++ b/templates/forms/event-editor.php
@@ -145 +145 @@
+			// FIX: esc_html( $_REQUEST['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr($_REQUEST['redirect_to']); ?>" >
```

### ⚫ XSS — `templates/forms/location-editor.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/forms/location-editor.php
+++ b/templates/forms/location-editor.php
@@ -75 +75 @@
+			// FIX: esc_html( $_REQUEST['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr($_REQUEST['redirect_to']); ?>" />
```

### ⚫ XSS — `templates/tables/events.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -36 +36 @@
+						// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 						<a href='<?php echo add_query_arg('admin_mode', 1, $url); ?>' <?php echo ( !empty($_GET['admin_mode']) ) ? 'class="current"':''; ?>><?php esc_html_e ( 'All Events', 'events-manager'); ?></a> &nbsp;|&nbsp;
```

### ⚫ XSS — `templates/tables/events.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -37 +37 @@
+						// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 						<a href='<?php echo add_query_arg('admin_mode', null, $url); ?>' <?php echo ( empty($_GET['admin_mode']) ) ? 'class="current"':''; ?>><?php esc_html_e ( 'My Events', 'events-manager'); ?></a>
```

### ⚫ XSS — `templates/tables/events.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -43 +43 @@
+				// FIX: esc_html( $_REQUEST['em_search'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" id="post-search-input" name="em_search" value="<?php echo (!empty($_REQUEST['em_search'])) ? esc_attr($_REQUEST['em_search']):''; ?>" />
```

### ⚫ XSS — `templates/tables/events.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/tables/events.php
+++ b/templates/tables/events.php
@@ -45 +45 @@
+				// FIX: esc_html( $_REQUEST['view'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="view" value="<?php echo esc_attr($_REQUEST['view']); ?>" />
```

---

```
======================================
Round Summary

Target:          events-manager
Version:         7.4.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      73  FalsePositives(x-verified): 30
Root Cause:      echo "<a href='$tab_link#$tab_key' id='em-menu-$tab_key' class='nav-tab $active_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
