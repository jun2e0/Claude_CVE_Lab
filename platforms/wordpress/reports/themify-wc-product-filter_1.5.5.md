# Vulnerability Scan Report — `themify-wc-product-filter` v1.5.5

- Generated: 2026-08-04 12:22:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `acd2ca28e83a0a3d23a1c77a736f481a51c29b65ebaa2a0f0a6674e80a69e8e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 12 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/partials/tax.php:21` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -21 +21 @@
+            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
             <label class="wpf_color_name" for="wpf_<?php echo $type ?>_<?php echo $cat->term_id ?>_color"><?php echo $cat->name ?></label>
```

### 🟠 XSS — `admin/partials/tax.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -24 +24 @@
+            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
             <label class="wpf_color_wrap" for="wpf_<?php echo $type ?>_<?php echo $cat->term_id ?>_color_bg">
```

### 🟠 XSS — `admin/partials/tax.php:26` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -26 +26 @@
+                // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="wpf_color_picker" type="text" id="wpf_<?php echo $type ?>_<?php echo $cat->term_id ?>_color_bg" name="[<?php echo $type ?>][color_bg_<?php echo $cat->term_id ?>]" <?php if (!empty($module['color_bg_' . $cat->term_id])): ?>data-value="<?php echo $module['color_bg_' . $cat->term_id] ?>"<?php endif; ?> />
```

### 🟠 XSS — `admin/partials/tax.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -28 +28 @@
+            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
             <label class="wpf_color_wrap" for="wpf_<?php echo $type ?>_<?php echo $cat->term_id ?>_color_text">
```

### 🟠 XSS — `admin/partials/tax.php:30` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -30 +30 @@
+                // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="wpf_color_picker" type="text" id="wpf_<?php echo $type ?>_<?php echo $cat->term_id ?>_color_text" name="[<?php echo $type ?>][color_text_<?php echo $cat->term_id ?>]" <?php if (!empty($module['color_text_' . $cat->term_id])): ?>data-value="<?php echo $module['color_text_' . $cat->term_id] ?>"<?php endif; ?> />
```

### 🟠 XSS — `admin/partials/tax.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -32 +32 @@
+            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
             <label class="wpf_color_wrap wpf_color_text" for="wpf_<?php echo $type ?>_text_<?php echo $cat->term_id ?>">
```

### 🟠 XSS — `admin/partials/tax.php:36` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -36 +36 @@
+            // FIX: esc_html( $module['image_bg_' . $cat->term_id] )   /* or esc_attr / wp_kses_post depending on context */
             <label class="wpf_color_wrap wpf_background_image <?php if (!empty($module['image_bg_' . $cat->term_id])): ?> has-image <?php endif;?>" for="wpf_<?php echo $type ?>_<?php echo $cat->term_id ?>_image_bg">
```

### 🟠 XSS — `admin/partials/tax.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -38 +38 @@
+                // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="" type="text" id="wpf_<?php echo $type ?>_<?php echo $cat->term_id ?>_image_bg"
```

### 🟠 XSS — `admin/partials/tax.php:39` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -39 +39 @@
+                       // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                        name="[<?php echo $type ?>][image_bg_<?php echo $cat->term_id ?>]"
```

### 🟠 XSS — `admin/partials/tax.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -40 +40 @@
+                       // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                        name="wpf_<?php echo $type ?>_<?php echo $cat->term_id ?>_image_bg"
```

### 🟠 XSS — `includes/class-wpf-form.php:1411` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wpf-form.php
+++ b/includes/class-wpf-form.php
@@ -1411 +1411 @@
+                        // FIX: esc_html( $is_tax )   /* or esc_attr / wp_kses_post depending on context */
                         <ul class="wpf_tax_items"<?php echo $is_tax?' data-url="'.$url.'"':''; ?>>
```

### 🟠 XSS — `public/class-wpf-public.php:217` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-wpf-public.php
+++ b/public/class-wpf-public.php
@@ -217 +217 @@
+				// FIX: esc_html( $wpf_form )   /* or esc_attr / wp_kses_post depending on context */
 				echo $wpf_form->public_themplate( $forms[ $slug ], self::$result_page, $request );
```

### 🟡 XSS — `admin/partials/tax.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tax.php
+++ b/admin/partials/tax.php
@@ -44 +44 @@
+// FIX: esc_html( $module['image_bg_' . $cat->term_id] )   /* or esc_attr / wp_kses_post depending on context */
 <img class="preview-image-wraper" src="<?php echo $module['image_bg_' . $cat->term_id] ?>" alt="">
```

### 🔵 HEADER_INJECTION — `admin/class-wpf-admin.php:130` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpf-admin.php
+++ b/admin/class-wpf-admin.php
@@ -130 +130 @@
+                // FIX: strip CR/LF and sanitize before header( $tid )
                 header('Content-Disposition: attachment; filename=wpf-filter-' .$tid. '-export-' . date('m-d-Y') . '.json');
```

### ⚪ FILE_DELETE — `admin/class-wpf-admin.php:224` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `filesystem_delete`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpf-admin.php
+++ b/admin/class-wpf-admin.php
@@ -224 +224 @@
+                            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
                             $wp_filesystem->delete($path . $f, true);
```

### ⚪ XSS — `public/class-wpf-public.php:235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-wpf-public.php
+++ b/public/class-wpf-public.php
@@ -235 +235 @@
+		// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 		echo self::$result . '</div>';
```

### ⚪ LFI — `public/class-wpf-public.php:541` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-wpf-public.php
+++ b/public/class-wpf-public.php
@@ -541 +541 @@
+					// FIX: use an allowlist; validate_file($data['include']) and restrict to a known base dir
 					'include_children' => !isset( $data['include'] ) || $data['include'] !== 'no'
```

### 🟣 BROKEN_ACCESS_CONTROL — `public/class-wpf-public.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpf_autocomplete`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler autocomplete() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/class-wpf-form.php:1214` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from REST-PARAM in get_terms - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-wpf-admin.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpf-admin.php
+++ b/admin/class-wpf-admin.php
@@ -133 +133 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($data);
```

### ⚫ XSS — `admin/class-wpf-admin.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpf-admin.php
+++ b/admin/class-wpf-admin.php
@@ -319 +319 @@
+           // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
            echo  wp_json_encode($result);
```

### ⚫ XSS — `admin/class-wpf-admin.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpf-admin.php
+++ b/admin/class-wpf-admin.php
@@ -159 +159 @@
+             // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
              echo wp_json_encode($this->import($_FILES['import']));
```

### ⚫ XSS — `admin/partials/list.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/list.php
+++ b/admin/partials/list.php
@@ -30 +30 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>"/>
```

### ⚫ XSS — `includes/class-wpf-form.php:880` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpf-form.php
+++ b/includes/class-wpf-form.php
@@ -880 +880 @@
+                // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" value="<?php echo sanitize_text_field( $_GET['s'] ); ?>" name="s" />
```

---

```
======================================
Round Summary

Target:          themify-wc-product-filter
Version:         1.5.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      19  FalsePositives(x-verified): 5
Root Cause:      <label class="wpf_color_name" for="wpf_<?php echo $type ?>_<?php echo $cat->term
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
