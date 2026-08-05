# Vulnerability Scan Report — `wonderplugin-slider-lite` v14.5

- Generated: 2026-08-05 07:50:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ecc772f7f270be097824e1eb3117671c7508544b3b187f2d0d619ba175f43c92`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 20 |

> Knowledge base has 22 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:438` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -438 +438 @@
+		// FIX: esc_html( $_REQUEST['itemid'] )   /* or esc_attr / wp_kses_post depending on context */
 		<h2><?php _e( 'View Slider', 'wonderplugin_slider' ); ?> <a href="<?php echo admin_url('admin.php?page=wonderplugin_slider_edit_item') . '&itemid=' . $_REQUEST['itemid']; ?>" class="add-new-h2"> <?php _e( 'Edit Slider', 'wonderplugin_slider' ); ?>  </a> </h2>
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -448 +448 @@
-		echo $this->controller->generate_body_code( $_REQUEST['itemid'], true, null ); 
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+		echo $this->controller->generate_body_code( $_REQUEST['itemid'], true, null );
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -315 +315 @@
+				// FIX: esc_html( $ret['message'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div class="error"><p>' . $ret['message'] . '</p></div>';
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -484 +484 @@
+				// FIX: esc_html( $trashed )   /* or esc_attr / wp_kses_post depending on context */
 				printf( _n('%d slider moved to the trash.', '%d sliders moved to the trash.', $trashed), $trashed );
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -513 +513 @@
+				// FIX: esc_html( $restored )   /* or esc_attr / wp_kses_post depending on context */
 				printf( _n('%d slider restored.', '%d sliders restored.', $restored), $restored );
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -542 +542 @@
+				// FIX: esc_html( $deleted )   /* or esc_attr / wp_kses_post depending on context */
 				printf( _n('%d slider deleted.', '%d sliders deleted.', $deleted), $deleted );
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -553 +553 @@
+				// FIX: esc_html( $cloned_id )   /* or esc_attr / wp_kses_post depending on context */
 				printf( 'New slider created with ID: %d', $cloned_id );
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -601 +601 @@
+		// FIX: esc_html( $_REQUEST['itemid'] )   /* or esc_attr / wp_kses_post depending on context */
 		<h2><?php _e( 'Edit Slider', 'wonderplugin_slider' ); ?> <a href="<?php echo admin_url('admin.php?page=wonderplugin_slider_show_item') . '&itemid=' . $_REQUEST['itemid']; ?>" class="add-new-h2"> <?php _e( 'View Slider', 'wonderplugin_slider' ); ?>  </a> </h2>
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -606 +606 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->creator->render( $_REQUEST['itemid'], $this->controller->get_item_data( $_REQUEST['itemid'] ), $settings['thumbnailsize'] );
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:690` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -690 +690 @@
+			// FIX: esc_html( $ret['id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<a href='" . admin_url('admin.php?page=wonderplugin_slider_edit_item') . '&itemid=' . $ret['id'] . "' class='add-new-h2'>Edit Slider</a>";
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -691 +691 @@
+			// FIX: esc_html( $ret['id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<a href='" . admin_url('admin.php?page=wonderplugin_slider_show_item') . '&itemid=' . $ret['id'] . "' class='add-new-h2'>View Slider</a>";
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:695` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -695 +695 @@
+			// FIX: esc_html( $ret['id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div class='updated'><p>To embed the slider into your page or post, use shortcode:  [wonderplugin_slider id=" . $ret['id'] . "]</p></div>";
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:696` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -696 +696 @@
-			echo "<div class='updated'><p>To embed the slider into your template, use php code:  &lt;?php echo do_shortcode('[wonderplugin_slider id=" . $ret['id'] . "]'); ?&gt;</p></div>"; 
+			// FIX: esc_html( $ret['id'] )   /* or esc_attr / wp_kses_post depending on context */
+			echo "<div class='updated'><p>To embed the slider into your template, use php code:  &lt;?php echo do_shortcode('[wonderplugin_slider id=" . $ret['id'] . "]'); ?&gt;</p></div>";
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:702` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -702 +702 @@
+			// FIX: esc_html( $ret['message'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div class='error'><p>Error Message: " . ((isset($ret['message'])) ? $ret['message'] : "") . "</p></div>";
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:703` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -703 +703 @@
+			// FIX: esc_html( $ret['errorcontent'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div class='error'><p>Error Content: " . ((isset($ret['errorcontent'])) ? $ret['errorcontent'] : "") . "</p></div>";
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:774` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -774 +774 @@
+				// FIX: esc_html( $import_return['success'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div class="' . ($import_return['success'] ? 'wonderplugin-updated' : 'wonderplugin-error') . '"><p>' . $import_return['message'] . '</p></div>';
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -841 +841 @@
+        		// FIX: esc_html( $search_return['success'] )   /* or esc_attr / wp_kses_post depending on context */
         		echo '<div class="' . ($search_return['success'] ? 'wonderplugin-updated' : 'wonderplugin-error') . '"><p>' . $search_return['message'] . '</p></div>';
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -410 +410 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_html($_REQUEST['page']); ?>" />
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -440 +440 @@
+		// FIX: esc_html( $_REQUEST['itemid'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="updated"><p style="text-align:center;">  <?php _e( 'To embed the slider into your page, use shortcode: ', 'wonderplugin_slider' ); ?> <?php echo esc_attr('[wonderplugin_slider id=' . $_REQUEST['itemid'] . ']'); ?></p></div>
```

### ⚫ XSS — `app/class-wonderplugin-slider-view.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-slider-view.php
+++ b/app/class-wonderplugin-slider-view.php
@@ -442 +442 @@
+		// FIX: esc_html( $_REQUEST['itemid'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="updated"><p style="text-align:center;">  <?php _e( 'To embed the slider into your template, use php code: ', 'wonderplugin_slider' ); ?> <?php echo esc_attr('<?php echo do_shortcode(\'[wonderplugin_slider id=' . $_REQUEST['itemid'] . ']\'); ?>'); ?></p></div>
```

---

```
======================================
Round Summary

Target:          wonderplugin-slider-lite
Version:         14.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 20
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
