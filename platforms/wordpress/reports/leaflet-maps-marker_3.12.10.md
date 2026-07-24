# Vulnerability Scan Report — `leaflet-maps-marker` v3.12.10

- Generated: 2026-07-24 04:21:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ab242a3651a5bf334e12dbf6dc27c93c3bd7d1cc372204575fc308d873183e5d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 12 |
| ⚫ likely_false_positive | 17 |

## Findings (candidates / confirmed)

### 🔵 XSS — `inc/tinymce-plugin.php:52` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/tinymce-plugin.php
+++ b/inc/tinymce-plugin.php
@@ -52 +52 @@
+		// FIX: esc_html( $get_map_search_nonce )   /* or esc_attr / wp_kses_post depending on context */
 		if (!wp_verify_nonce($get_map_search_nonce, 'map-search-nonce')) { die(__('Security check failed - please call this function from the according admin page!','leaflet-maps-marker').''); };
```

### 🔵 XSS — `leaflet-layer.php:80` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-layer.php
+++ b/leaflet-layer.php
@@ -80 +80 @@
+		// FIX: esc_html( $wpdb )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script> window.location="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_layer&id=' . $wpdb->insert_id . '&status=published&Layername=' . $layername_quotes . '"; </script> ';
```

### 🔵 XSS — `leaflet-layer.php:376` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-layer.php
+++ b/leaflet-layer.php
@@ -376 +376 @@
+		// FIX: esc_html( $isedit )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="action" value="<?php echo ($isedit ? 'edit' : 'add') ?>" />
```

### 🔵 XSS — `leaflet-layer.php:393` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-layer.php
+++ b/leaflet-layer.php
@@ -393 +393 @@
+		// FIX: esc_html( $isedit )   /* or esc_attr / wp_kses_post depending on context */
 		<?php echo ($isedit === true) ?' "' . stripslashes($name) . '" (ID '.$id.')' : '' ?></h1>
```

### 🔵 XSS — `leaflet-list-layers.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-list-layers.php
+++ b/leaflet-list-layers.php
@@ -44 +44 @@
+	// FIX: esc_html( $showall )   /* or esc_attr / wp_kses_post depending on context */
 	<?php echo $showall = (isset($_POST['searchtext']) != NULL) ? "<a style=\"text-decoration:none;\" href=\"" . LEAFLET_WP_ADMIN_URL . "admin.php?page=leafletmapsmarker_layers\">" . __('list all layers','leaflet-maps-marker') . "</a>" : ""; ?>
```

### 🔵 XSS — `leaflet-list-markers.php:112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-list-markers.php
+++ b/leaflet-list-markers.php
@@ -112 +112 @@
+		// FIX: esc_html( $showall )   /* or esc_attr / wp_kses_post depending on context */
 		<?php echo $showall = (isset($_POST['searchtext']) != NULL) ? "<a style=\"text-decoration:none;\" href=\"" . LEAFLET_WP_ADMIN_URL . "admin.php?page=leafletmapsmarker_markers\">" . __('list all markers','leaflet-maps-marker') . "</a>" : ""; ?>
```

### 🔵 XSS — `leaflet-list-markers.php:116` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-list-markers.php
+++ b/leaflet-list-markers.php
@@ -116 +116 @@
+		// FIX: esc_html( $_POST['searchtext'] )   /* or esc_attr / wp_kses_post depending on context */
 		<?php echo (isset($_POST['searchtext']) != NULL) ? __('Search result','leaflet-maps-marker') : __('Total','leaflet-maps-marker') ?>: <?php echo $mcount; echo ' ' . $mcount_singular_plural = ($mcount == 1) ? __('marker','leaflet-maps-marker') : __('markers','leaflet-maps-marker'); echo $pager; ?>
```

### 🔵 XSS — `leaflet-marker.php:290` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-marker.php
+++ b/leaflet-marker.php
@@ -290 +290 @@
+		// FIX: esc_html( $isedit )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="action" value="<?php echo ($isedit ? 'edit' : 'add') ?>" />
```

### 🔵 XSS — `leaflet-marker.php:308` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-marker.php
+++ b/leaflet-marker.php
@@ -308 +308 @@
+		// FIX: esc_html( $isedit )   /* or esc_attr / wp_kses_post depending on context */
 		<?php echo ($isedit === true) ? ' "' . stripslashes($markername) . '" (ID '.$id.')' : '' ?>
```

### 🔵 XSS — `leaflet-marker.php:967` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-marker.php
+++ b/leaflet-marker.php
@@ -967 +967 @@
+					// FIX: esc_html( $datetime_ios_workaround )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="<?php echo $datetime_ios_workaround; ?>" id="kml_timestamp" name="kml_timestamp" value="<?php echo $kml_timestamp ; ?>" /><br/>
```

### 🔵 XSS — `leaflet-marker.php:999` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-marker.php
+++ b/leaflet-marker.php
@@ -999 +999 @@
+	// FIX: esc_html( $margin_top )   /* or esc_attr / wp_kses_post depending on context */
 	<input id="submit_bottom" disabled style="font-weight:bold;<?php echo $margin_top = ($isedit === false) ? 'margin-top:17px;' : '' ?>" type="submit" name="marker" class="submit button-primary" value="<?php ($isedit === true) ? _e('update','leaflet-maps-marker') : _e('publish','leaflet-maps-marker') ?>" />
```

### 🔵 XSS — `leaflet-tools.php:21` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -21 +21 @@
+	// FIX: esc_html( $toolnonce )   /* or esc_attr / wp_kses_post depending on context */
 	if (! wp_verify_nonce($toolnonce, 'tool-nonce') ) { die('<br/>'.__('Security check failed - please call this function from the according admin page!','leaflet-maps-marker').''); };
```

## Cross-verified false positives

### ⚫ XSS — `leaflet-layer.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-layer.php
+++ b/leaflet-layer.php
@@ -122 +122 @@
+		// FIX: esc_html( $oid )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script> window.location="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_layer&id=' . $oid . '&status=updated&Layername=' . urlencode($_POST['name']) . '"; </script> ';
```

### ⚫ XSS — `leaflet-list-layers.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-list-layers.php
+++ b/leaflet-list-layers.php
@@ -41 +41 @@
+		// FIX: esc_html( $_POST['searchtext'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" id="searchtext" name="searchtext" value="<?php echo (isset($_POST['searchtext']) != NULL) ? htmlspecialchars(stripslashes($_POST['searchtext'])) : "" ?>"/>
```

### ⚫ SQLI — `leaflet-list-markers.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-list-markers.php
+++ b/leaflet-list-markers.php
@@ -98 +98 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( "UPDATE `$table_name_markers` SET `layer` = " . intval($_POST['layer']) . " where `id` IN (" . $checked_markers . ")");
```

### ⚫ XSS — `leaflet-list-markers.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-list-markers.php
+++ b/leaflet-list-markers.php
@@ -99 +99 @@
+		// FIX: esc_html( $checked_markers )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . __('The selected markers have been assigned to the selected layer','leaflet-maps-marker') . ' (' . __('Marker','leaflet-maps-marker') . ' ID ' . htmlspecialchars($checked_markers) . ', ' . __('Layer','leaflet-maps-marker') . ' ID ' . htmlspecialchars($_POST['layer']) . ')</div>';
```

### ⚫ XSS — `leaflet-list-markers.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-list-markers.php
+++ b/leaflet-list-markers.php
@@ -109 +109 @@
+			// FIX: esc_html( $_POST['searchtext'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" id="searchtext" name="searchtext" value="<?php echo (isset($_POST['searchtext']) != NULL) ? htmlspecialchars(stripslashes($_POST['searchtext'])) : "" ?>"/>
```

### ⚫ XSS — `leaflet-marker.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-marker.php
+++ b/leaflet-marker.php
@@ -128 +128 @@
+		// FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script> window.location="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_marker&id=' . intval($_POST['id']) . '&status=updated"; </script> ';
```

### ⚫ XSS — `leaflet-marker.php:530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-marker.php
+++ b/leaflet-marker.php
@@ -530 +530 @@
+					// FIX: esc_html( $location_input_css )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input style="margin:0px;width:640px;' . $location_input_css . '" type="text" id="address" name="address" value="' . stripslashes(htmlspecialchars($address)) . '" placeholder="' .  $placeholder_text . '" />';
```

### ⚫ XSS — `leaflet-marker.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-marker.php
+++ b/leaflet-marker.php
@@ -535 +535 @@
+						// FIX: esc_html( $address )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span id="popup-address" style="display:none;">' . stripslashes(htmlspecialchars($address)) . '</span>';
```

### ⚫ XSS — `leaflet-marker.php:682` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-marker.php
+++ b/leaflet-marker.php
@@ -682 +682 @@
+							// FIX: esc_html( $address )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<span id="popup-address" style="display:none;">' . stripslashes(htmlspecialchars($address)) . '</span>';
```

### ⚫ XSS — `leaflet-tools.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -26 +26 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . sprintf( esc_attr__('All markers from layer ID %1$s have been successfully assigned to layer ID %2$s','leaflet-maps-marker'), htmlspecialchars($_POST['layer_assign_from']), htmlspecialchars($_POST['layer_assign_to'])) . '</div><br/><a class="button-secondary" href="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_tools">' . __('Back to Tools', 'leaflet-maps-marker') . '</a></p>';
```

### ⚫ XSS — `leaflet-tools.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -33 +33 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . sprintf( esc_attr__('The basemap for the selected markers has been successfully set to %1$s','leaflet-maps-marker'), htmlspecialchars($_POST['basemap'])) . '</div><br/><a class="button-secondary" href="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_tools">' . __('Back to Tools', 'leaflet-maps-marker') . '</a></p>';
```

### ⚫ XSS — `leaflet-tools.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -64 +64 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . sprintf( esc_attr__('The map size for the selected markers has been successfully set to width =  %1$s %2$s and height = %3$s px','leaflet-maps-marker'), intval($_POST['mapwidth']), htmlspecialchars($_POST['mapwidthunit']), htmlspecialchars($_POST['mapheight'])) . '</div><br/><a class="button-secondary" href="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_tools">' . __('Back to Tools', 'leaflet-maps-marker') . '</a></p>';
```

### ⚫ XSS — `leaflet-tools.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -70 +70 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . sprintf( esc_attr__('Zoom level for the selected markers has been successfully set to %1$s','leaflet-maps-marker'), intval($_POST['zoom'])) . '</div><br/><a class="button-secondary" href="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_tools">' . __('Back to Tools', 'leaflet-maps-marker') . '</a></p>';
```

### ⚫ XSS — `leaflet-tools.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -107 +107 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . sprintf( esc_attr__('The basemap for all layers has been successfully set to %1$s','leaflet-maps-marker'), htmlspecialchars($_POST['basemap-layer'])) . '</div><br/><a class="button-secondary" href="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_tools">' . __('Back to Tools', 'leaflet-maps-marker') . '</a></p>';
```

### ⚫ XSS — `leaflet-tools.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -138 +138 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . sprintf( esc_attr__('The map size for all layers has been successfully set to width =  %1$s %2$s and height = %3$s px','leaflet-maps-marker'), htmlspecialchars($_POST['mapwidth-layer']), htmlspecialchars($_POST['mapwidthunit-layer']), htmlspecialchars($_POST['mapheight-layer'])) . '</div><br/><a class="button-secondary" href="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_tools">' . __('Back to Tools', 'leaflet-maps-marker') . '</a></p>';
```

### ⚫ XSS — `leaflet-tools.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -144 +144 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . sprintf( esc_attr__('Zoom level for all layers has been successfully set to %1$s','leaflet-maps-marker'), htmlspecialchars($_POST['zoom-layer'])) . '</div><br/><a class="button-secondary" href="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_tools">' . __('Back to Tools', 'leaflet-maps-marker') . '</a></p>';
```

### ⚫ XSS — `leaflet-tools.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leaflet-tools.php
+++ b/leaflet-tools.php
@@ -168 +168 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p><div class="updated" style="padding:10px;">' . sprintf( esc_attr__('All markers from layer ID %1$s have been successfully deleted','leaflet-maps-marker'), htmlspecialchars($_POST['delete_from_layer'])) . '</div><br/><a class="button-secondary" href="' . LEAFLET_WP_ADMIN_URL . 'admin.php?page=leafletmapsmarker_tools">' . __('Back to Tools', 'leaflet-maps-marker') . '</a></p>';
```

---

```
======================================
Round Summary

Target:          leaflet-maps-marker
Version:         3.12.10
Finding:         xss via die/exit
Status:          inconclusive_authgated
Candidates:      12  FalsePositives(x-verified): 17
Root Cause:      if (!wp_verify_nonce($get_map_search_nonce, 'map-search-nonce')) { die(__('Secur
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
