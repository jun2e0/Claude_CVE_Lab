# Vulnerability Scan Report — `codepeople-post-map` v1.2.9

- Generated: 2026-08-03 10:12:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fd7f3fc277095b50929feeacc79a9c6272c117d9c61689ef168999c9e42a9050`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 23 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `feedback/cp-feedback.php:90` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/feedback/cp-feedback.php
+++ b/feedback/cp-feedback.php
@@ -90 +90 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 XSS — `include/functions.php:1139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -1139 +1139 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="cpm_load_resources_in_footer" <?php echo (get_option('cpm_load_resources_in_footer', false)) ? 'checked' : '';  ?> /> <?php _e( 'Load required resources (javascript files) in footer','codepeople-post-map'); ?>
```

### 🟢 XSS — `include/functions.php:1249` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -1249 +1249 @@
+// FIX: esc_html( $str )   /* or esc_attr / wp_kses_post depending on context */
 print $str;
```

### 🔵 OPTIONS_WRITE — `include/functions.php:1025` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -1025 +1025 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('cpm_config', $options);
```

### 🔵 OPTIONS_WRITE — `include/functions.php:1026` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -1026 +1026 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('cpm_load_resources_in_footer', (isset($_POST['cpm_load_resources_in_footer'])) ? true : false);
```

### ⚪ XSS — `include/functions.php:418` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -418 +418 @@
+					// FIX: esc_html( $options['dynamic_zoom'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="cpm_map[dynamic_zoom]" id="cpm_map_dynamic_zoom" <?php echo ( ( isset($options['dynamic_zoom'] ) && $options['dynamic_zoom'] ) ? 'CHECKED' : '' ); ?> /> <?php _e( 'Allows to adjust the zoom dynamically to display all points on map', 'codepeople-post-map' ); ?>
```

### ⚪ XSS — `include/functions.php:449` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -449 +449 @@
+						// FIX: esc_html( $options['align'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="left" <?php echo((isset($options['align']) && $options['align'] == 'left') ? 'selected': ''); ?>><?php _e('left', 'codepeople-post-map'); ?></option>
```

### ⚪ XSS — `include/functions.php:450` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -450 +450 @@
+						// FIX: esc_html( $options['align'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="center" <?php echo((isset($options['align']) && $options['align'] == 'center') ? 'selected': ''); ?>><?php _e('center', 'codepeople-post-map'); ?></option>
```

### ⚪ XSS — `include/functions.php:451` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -451 +451 @@
+						// FIX: esc_html( $options['align'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="right" <?php echo((isset($options['align']) && $options['align'] == 'right') ? 'selected': ''); ?>><?php _e('right', 'codepeople-post-map'); ?></option>
```

### ⚪ XSS — `include/functions.php:459` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -459 +459 @@
+						// FIX: esc_html( $options['type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="ROADMAP" <?php echo ((isset($options['type']) && $options['type']=='ROADMAP') ? 'selected' : '');?>><?php _e('ROADMAP - Displays a normal street map', 'codepeople-post-map');?></option>
```

### ⚪ XSS — `include/functions.php:460` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -460 +460 @@
+						// FIX: esc_html( $options['type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="SATELLITE" <?php echo ((isset($options['type']) && $options['type']=='SATELLITE') ? 'selected' : '');?>><?php _e('SATELLITE - Displays satellite images', 'codepeople-post-map');?></option>
```

### ⚪ XSS — `include/functions.php:461` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -461 +461 @@
+						// FIX: esc_html( $options['type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="TERRAIN" <?php echo ((isset($options['type']) && $options['type']=='TERRAIN') ? 'selected' : '');?>><?php _e('TERRAIN - Displays maps with physical features such as terrain and vegetation', 'codepeople-post-map');?></option>
```

### ⚪ XSS — `include/functions.php:462` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -462 +462 @@
+						// FIX: esc_html( $options['type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="HYBRID" <?php echo ((isset($options['type']) && $options['type']=='HYBRID') ? 'selected' : '');?>><?php _e('HYBRID - Displays a transparent layer of major streets on satellite images', 'codepeople-post-map');?></option>
```

### ⚪ XSS — `include/functions.php:473` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -473 +473 @@
+                    // FIX: esc_html( $options['drag_map'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="checkbox" name="cpm_map[drag_map]" id="cpm_drag_map" <?php echo ((!isset( $options['drag_map'] ) || $options['drag_map']) ? 'CHECKED' : '');?> />
```

### ⚪ XSS — `include/functions.php:480` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -480 +480 @@
+						// FIX: esc_html( $options['display'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="icon" <?php echo ((isset($options['display']) && $options['display']=='icon') ? 'selected' : '');?>><?php _e('as icon', 'codepeople-post-map'); ?></option>
```

### ⚪ XSS — `include/functions.php:481` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -481 +481 @@
+						// FIX: esc_html( $options['display'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="map" <?php echo ((isset($options['display']) && $options['display']=='map') ? 'selected' : '');?>><?php _e('as full map', 'codepeople-post-map'); ?></option>
```

### ⚪ XSS — `include/functions.php:489` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -489 +489 @@
+                    // FIX: esc_html( $options['show_window'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="checkbox" id="cpm_show_window" name="cpm_map[show_window]" value="true" <?php echo ((isset($options['show_window']) && $options['show_window']) ? 'checked' : '');?>><span> <?php _e( 'Display the bubbles associated to the points', 'codepeople-post-map');?></span>
```

### ⚪ XSS — `include/functions.php:496` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -496 +496 @@
+                    // FIX: esc_html( $options['show_default'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="checkbox" id="cpm_show_default" name="cpm_map[show_default]" value="true" <?php echo ((isset($options['show_default']) && $options['show_default']) ? 'checked' : '');?>><span> <?php _e( 'Display a bubble opened by default', 'codepeople-post-map' ); ?></span>
```

### ⚪ XSS — `include/functions.php:507` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -507 +507 @@
+						// FIX: esc_html( $options['tooltip'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="radio" name="cpm_map[tooltip]" value="title" <?php echo ((!isset($options['tooltip']) || $options['tooltip'] == 'title') ? 'checked' : '');?> /><span> <?php _e( 'Point location name', 'codepeople-post-map' ); ?></span><br />
```

### ⚪ XSS — `include/functions.php:508` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -508 +508 @@
+						// FIX: esc_html( $options['tooltip'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="radio" name="cpm_map[tooltip]" value="address" <?php echo ((isset($options['tooltip']) && $options['tooltip'] == 'address') ? 'checked' : '');?> /><span> <?php _e( 'Point address', 'codepeople-post-map' ); ?></span><br />
```

### ⚪ XSS — `include/functions.php:509` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -509 +509 @@
+						// FIX: esc_html( $options['tooltip'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="radio" name="cpm_map[tooltip]" value="none" <?php echo ((isset($options['tooltip']) && $options['tooltip'] == 'none') ? 'checked' : '');?> /><span> <?php _e( 'None', 'codepeople-post-map' ); ?></span>
```

### ⚪ XSS — `include/functions.php:516` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -516 +516 @@
+						// FIX: esc_html( $options['featured_image'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="checkbox" id="cpm_featured_image" name="cpm_map[featured_image]" value="true" <?php echo ((isset($options['featured_image']) && $options['featured_image']) ? 'checked' : '');?>><span> <?php _e( 'Displays the Featured Image in posts and pages in the infowindows, if the points don\'t have associated an image', 'codepeople-post-map' ); ?></span>
```

### ⚪ XSS — `include/functions.php:607` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -607 +607 @@
+                    // FIX: esc_html( $options['trafficlayer'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="checkbox" name="cpm_map[trafficlayer]" <?php if( isset($options['trafficlayer']) && $options['trafficlayer'] ) print 'CHECKED'; ?>><span> <?php _e( 'Displays a layer over the map for traffic', 'codepeople-post-map'); ?></span>
```

### ⚪ XSS — `include/functions.php:614` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -614 +614 @@
+					// FIX: esc_html( $options['streetviewcontrol'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="cpm_map[streetviewcontrol]" id="cpm_map_streetviewcontrol" value="true" <?php echo ((isset($options['streetviewcontrol']) && $options['streetviewcontrol']) ? 'checked' : '');?> />
```

### ⚪ XSS — `include/functions.php:616` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -616 +616 @@
+					// FIX: esc_html( $options['mousewheel'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="cpm_map[mousewheel]" id="cpm_map_mousewheel" value="true" <?php echo ((isset($options['mousewheel']) && $options['mousewheel']) ? 'checked' : '');?> />
```

### ⚪ XSS — `include/functions.php:618` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -618 +618 @@
+					// FIX: esc_html( $options['zoompancontrol'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="cpm_map[zoompancontrol]" id="cpm_map_zoompancontrol" value="true" <?php echo ((isset($options['zoompancontrol']) && $options['zoompancontrol']) ? 'checked' : '');?> />
```

### ⚪ XSS — `include/functions.php:620` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -620 +620 @@
+					// FIX: esc_html( $options['fullscreencontrol'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="cpm_map[fullscreencontrol]" id="cpm_map_fullscreencontrol" value="true" <?php echo ((isset($options['fullscreencontrol']) && $options['fullscreencontrol']) ? 'checked' : '');?> />
```

### ⚪ XSS — `include/functions.php:622` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -622 +622 @@
+					// FIX: esc_html( $options['typecontrol'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="cpm_map[typecontrol]" id="cpm_map_typecontrol" value="true" <?php echo ((isset($options['typecontrol']) && $options['typecontrol']) ? 'checked' : '');?> />
```

## Cross-verified false positives

### ⚫ XSS — `include/functions.php:272` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -272 +272 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			print '<option value="'.esc_attr($key).'" '.((isset($options['language']) && $options['language'] == $key) ? 'selected' : '').'>'.$value.'</option>';
```

### ⚫ XSS — `include/functions.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -731 +731 @@
+				// FIX: esc_html( $options['address'] )   /* or esc_attr / wp_kses_post depending on context */
 				if(!empty($options['address']))   echo 'cpm_point["address"]='   . wp_json_encode( $options['address'] )   . ';';
```

### ⚫ XSS — `include/functions.php:733` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -733 +733 @@
+					// FIX: esc_html( $options['latitude'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo 'cpm_point["latitude"]='  . wp_json_encode( $options['latitude'] )  . ';';
```

### ⚫ XSS — `include/functions.php:734` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -734 +734 @@
+					// FIX: esc_html( $options['longitude'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo 'cpm_point["longitude"]=' . wp_json_encode( $options['longitude'] ) . ';';
```

### ⚫ XSS — `include/functions.php:1126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -1126 +1126 @@
+				// FIX: esc_html( $options['wpml'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label style="margin-right:20px;"><input type="radio" name="cpm_map[wpml]" value="all" <?php if ( ! isset( $options['wpml'] ) || 'all' == $options['wpml']) print 'CHECKED'; ?>> <?php esc_html_e( 'Load all points, no matter the website language' ); ?></label>
```

### ⚫ XSS — `include/functions.php:1127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -1127 +1127 @@
+				// FIX: esc_html( $options['wpml'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input type="radio" name="cpm_map[wpml]" value="some" <?php if ( isset( $options['wpml'] ) && 'some' == $options['wpml']) print 'CHECKED'; ?>> <?php esc_html_e( 'Load only the points in posts/pages in the active website language' ); ?></label>
```

---

```
======================================
Round Summary

Target:          codepeople-post-map
Version:         1.2.9
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      28  FalsePositives(x-verified): 6
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
