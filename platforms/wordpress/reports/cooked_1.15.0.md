# Vulnerability Scan Report — `cooked` v1.15.0

- Generated: 2026-07-28 01:21:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fff7ff5351987c9445e90d396be1127ce23b69b90e80c8ee9cc1ee5a3f61a8a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 12 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class.cooked-enqueues.php:81` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-enqueues.php
+++ b/includes/class.cooked-enqueues.php
@@ -81 +81 @@
+        // FIX: esc_html( $_GET['print'] )   /* or esc_attr / wp_kses_post depending on context */
         if (!isset($_GET['print'])) {
```

### 🟠 XSS — `includes/class.cooked-enqueues.php:89` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-enqueues.php
+++ b/includes/class.cooked-enqueues.php
@@ -89 +89 @@
+        // FIX: esc_html( $_GET['print'] )   /* or esc_attr / wp_kses_post depending on context */
         if (!isset($_GET['print'])) {
```

### 🟠 XSS — `includes/class.cooked-post-types.php:436` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-post-types.php
+++ b/includes/class.cooked-post-types.php
@@ -436 +436 @@
+        // FIX: esc_html( $_GET['print'] )   /* or esc_attr / wp_kses_post depending on context */
         if ( !isset($_GET['print']) && isset( $_cooked_settings['advanced'] ) && in_array( 'disable_public_recipes', $_cooked_settings['advanced'] ) ) {
```

### 🟠 XSS — `includes/class.cooked-recipes.php:345` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipes.php
+++ b/includes/class.cooked-recipes.php
@@ -345 +345 @@
+        // FIX: esc_html( $_GET['print'] )   /* or esc_attr / wp_kses_post depending on context */
         if ( is_singular('cp_recipe') && isset($_GET['print']) ):
```

### 🟠 XSS — `includes/class.cooked-recipes.php:868` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipes.php
+++ b/includes/class.cooked-recipes.php
@@ -868 +868 @@
+        // FIX: esc_html( $printing )   /* or esc_attr / wp_kses_post depending on context */
         $printing = ( is_singular('cp_recipe') && isset($_GET['print']) );
```

### 🟠 XSS — `includes/class.cooked-recipes.php:894` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipes.php
+++ b/includes/class.cooked-recipes.php
@@ -894 +894 @@
+        // FIX: esc_html( $printing )   /* or esc_attr / wp_kses_post depending on context */
         $printing = ( is_singular('cp_recipe') && isset($_GET['print']) );
```

### 🔵 FILE_UPLOAD — `includes/class.cooked-ajax.php:409` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-ajax.php
+++ b/includes/class.cooked-ajax.php
@@ -409 +409 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $upload = wp_handle_upload($_FILES['csv_file'], ['test_form' => false]);
```

### 🔵 XSS — `includes/class.cooked-recipe-meta.php:1184` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -1184 +1184 @@
+            // FIX: esc_html( $recipe_settings['nutrition'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="_recipe_settings[nutrition][etag]" value="<?php echo !empty($recipe_settings['nutrition']['etag']) ? $recipe_settings['nutrition']['etag'] : ''; ?>" />
```

## Cross-verified false positives

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -555 +555 @@
+                            // FIX: esc_html( $recipe_settings['excerpt'] )   /* or esc_attr / wp_kses_post depending on context */
                             <textarea name="_recipe_settings[excerpt]"><?php echo ( isset($recipe_settings['excerpt']) ? esc_textarea( $recipe_settings['excerpt'] ) : '' ); ?></textarea>
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -564 +564 @@
+                        // FIX: esc_html( $recipe_settings['seo_description'] )   /* or esc_attr / wp_kses_post depending on context */
                         <p><textarea name="_recipe_settings[seo_description]"><?php echo isset($recipe_settings['seo_description']) ? esc_textarea( $recipe_settings['seo_description'] ) : ''; ?></textarea></p>
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:578` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -578 +578 @@
+                                    // FIX: esc_html( $level )   /* or esc_attr / wp_kses_post depending on context */
                                     echo '<option value="' . esc_attr( $level ) . '"' . ( isset($recipe_settings['difficulty_level']) && $recipe_settings['difficulty_level'] == $level ? ' selected' : '' ) . '>' . esc_html( $name ) . '</option>';
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -584 +584 @@
+                            // FIX: esc_html( $recipe_settings['prep_time'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input id="cooked-prep-time" class="cooked-time-picker" type="number" step="any" name="_recipe_settings[prep_time]" value="<?php echo ( isset($recipe_settings['prep_time']) && $recipe_settings['prep_time'] ? esc_attr( $recipe_settings['prep_time'] ) : '' ); ?>" placeholder="--">
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:589` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -589 +589 @@
+                            // FIX: esc_html( $recipe_settings['cook_time'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input id="cooked-cook-time" class="cooked-time-picker" type="number" step="any" name="_recipe_settings[cook_time]" value="<?php echo ( isset($recipe_settings['cook_time']) && $recipe_settings['cook_time'] ? esc_attr( $recipe_settings['cook_time'] ) : '' ); ?>" placeholder="--">
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:594` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -594 +594 @@
+                            // FIX: esc_html( $recipe_settings['total_time'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input id="cooked-total-time" class="cooked-time-picker" type="number" step="any" name="_recipe_settings[total_time]" value="<?php echo ( isset($recipe_settings['total_time']) && $recipe_settings['total_time'] ? esc_attr( $recipe_settings['total_time'] ) : '' ); ?>" placeholder="--">
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -615 +615 @@
+                        // FIX: esc_html( $recipe_settings['notes'] )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea name="_recipe_settings[notes]"><?php echo ( isset($recipe_settings['notes']) ? esc_textarea( $recipe_settings['notes'] ) : '' ); ?></textarea>
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:1074` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -1074 +1074 @@
+                                    // FIX: esc_html( $nf['type'] )   /* or esc_attr / wp_kses_post depending on context */
                                     echo '<input type="' . esc_attr($nf['type']) . '"' . ( $nf['type'] == 'number' ? ' step="any"' : '' ) . ' placeholder="--" name="_recipe_settings[nutrition][' . esc_attr($slug) . ']" id="' . esc_attr($slug) . '" value="' . ( isset($recipe_settings['nutrition'][$slug]) ? esc_attr($recipe_settings['nutrition'][$slug]) : '' ) . '" />';
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:1083` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -1083 +1083 @@
+                                            // FIX: esc_html( $sub_nf['type'] )   /* or esc_attr / wp_kses_post depending on context */
                                             echo '<input type="' . esc_attr($sub_nf['type']) . '"' . ( $nf['type'] == 'number' ? ' step="any"' : '' ) . ' placeholder="--" name="_recipe_settings[nutrition][' . esc_attr($sub_slug) . ']" id="' . esc_attr($sub_slug) . '" value="' . ( isset($recipe_settings['nutrition'][$sub_slug]) ? esc_attr($recipe_settings['nutrition'][$sub_slug]) : '' ) . '" />';
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:1196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -1196 +1196 @@
+                        // FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<option value="' . esc_attr( $slug ) . '"' . ( isset($recipe_settings['gallery']['type']) && $recipe_settings['gallery']['type'] == $slug ? ' selected' : '' ) . '>' . esc_attr( $gtype['title'] ) . '</option>';
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -1208 +1208 @@
+                                // FIX: esc_html( $gid )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<option value="' . esc_attr( $gid ) . '"' . ( isset($recipe_settings['gallery'][$slug]) && $recipe_settings['gallery'][$slug] == $gid ? ' selected' : '' ) . '>' . esc_attr( $g ) . '</option>';
```

### ⚫ XSS — `includes/class.cooked-recipe-meta.php:1226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.cooked-recipe-meta.php
+++ b/includes/class.cooked-recipe-meta.php
@@ -1226 +1226 @@
+                    // FIX: esc_html( $recipe_settings['gallery'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" name="_recipe_settings[gallery][video_url]" value="<?php echo ( isset($recipe_settings['gallery']['video_url']) && $recipe_settings['gallery']['video_url'] ? esc_attr( $recipe_settings['gallery']['video_url'] ) : '' ); ?>" placeholder="ex. https://www.youtube.com/watch?v=abc123">
```

---

```
======================================
Round Summary

Target:          cooked
Version:         1.15.0
Finding:         xss via print
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 12
Root Cause:      if (!isset($_GET['print'])) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
