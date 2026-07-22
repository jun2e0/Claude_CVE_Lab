# Vulnerability Scan Report — `simple-floating-menu` v1.3.3

- Generated: 2026-07-22 10:21:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fd413c5f948c2bffe837e045ffab96ce007e65a975b64fd08b3a9060bca49a30`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 35 |

## Findings (candidates / confirmed)

### 🔵 LFI — `simple-floating-menu.php:1206` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -1206 +1206 @@
+            // FIX: use an allowlist; validate_file($sfm_settings) and restrict to a known base dir
             $sfm_settings = json_decode(file_get_contents($sfm_import_file), true);
```

## Cross-verified false positives

### ⚫ XSS — `simple-floating-menu.php:544` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -544 +544 @@
+                                                // FIX: esc_html( $sfm_settings['button_height'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . absint($sfm_settings['button_height']) . '" data-min="40" data-max="200" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:545` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -545 +545 @@
+                                                // FIX: esc_html( $sfm_settings['button_height'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-button-height" type="hidden" value="' . absint($sfm_settings['button_height']) . '" name="sfm_settings[button_height]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -555 +555 @@
+                                                // FIX: esc_html( $sfm_settings['button_width'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . absint($sfm_settings['button_width']) . '" data-min="40" data-max="200" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -556 +556 @@
+                                                // FIX: esc_html( $sfm_settings['button_width'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-button-width" type="hidden" value="' . absint($sfm_settings['button_width']) . '" name="sfm_settings[button_width]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -566 +566 @@
+                                                        // FIX: esc_html( $sfm_settings['button_shadow'] )   /* or esc_attr / wp_kses_post depending on context */
                                                         <input type="number" name="sfm_settings[button_shadow][x]" value="<?php echo absint($sfm_settings['button_shadow']['x']) ?>">
```

### ⚫ XSS — `simple-floating-menu.php:570` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -570 +570 @@
+                                                        // FIX: esc_html( $sfm_settings['button_shadow'] )   /* or esc_attr / wp_kses_post depending on context */
                                                         <input type="number" name="sfm_settings[button_shadow][y]" value="<?php echo absint($sfm_settings['button_shadow']['y']) ?>">
```

### ⚫ XSS — `simple-floating-menu.php:574` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -574 +574 @@
+                                                        // FIX: esc_html( $sfm_settings['button_shadow'] )   /* or esc_attr / wp_kses_post depending on context */
                                                         <input type="number" name="sfm_settings[button_shadow][blur]" value="<?php echo absint($sfm_settings['button_shadow']['blur']) ?>">
```

### ⚫ XSS — `simple-floating-menu.php:579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -579 +579 @@
+                                                            // FIX: esc_html( $sfm_settings['button_shadow'] )   /* or esc_attr / wp_kses_post depending on context */
                                                             <input type="text" class="sfm-color-picker" data-alpha-enabled="true" data-alpha-custom-width="30px" data-alpha-color-type="hex" name="sfm_settings[button_shadow][color]" value="<?php echo esc_attr($sfm_settings['button_shadow']['color']) ?>" data-default="#000000">
```

### ⚫ XSS — `simple-floating-menu.php:595` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -595 +595 @@
+                                                // FIX: esc_html( $sfm_settings['icon_size'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . absint($sfm_settings['icon_size']) . '" data-min="10" data-max="60" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -596 +596 @@
+                                                // FIX: esc_html( $sfm_settings['icon_size'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-icon-size" type="hidden" value="' . absint($sfm_settings['icon_size']) . '" name="sfm_settings[icon_size]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -606 +606 @@
+                                                // FIX: esc_html( $sfm_settings['icon_position'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . absint($sfm_settings['icon_position']) . '" data-min="-40" data-max="40" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:607` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -607 +607 @@
+                                                // FIX: esc_html( $sfm_settings['icon_position'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-icon-position" type="hidden" value="' . absint($sfm_settings['icon_position']) . '" name="sfm_settings[icon_position]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -634 +634 @@
+                                                                                // FIX: esc_html( $standard_font )   /* or esc_attr / wp_kses_post depending on context */
                                                                                 <option value="<?php echo esc_attr($standard_font); ?>" <?php selected($sfm_settings['tooltip_font']['family'], $standard_font); ?>><?php echo esc_html($standard_font); ?></option>
```

### ⚫ XSS — `simple-floating-menu.php:645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -645 +645 @@
+                                                                                // FIX: esc_html( $google_font )   /* or esc_attr / wp_kses_post depending on context */
                                                                                 <option value="<?php echo esc_attr($google_font); ?>" <?php selected($sfm_settings['tooltip_font']['family'], $google_font); ?>><?php echo esc_html($google_font); ?></option>
```

### ⚫ XSS — `simple-floating-menu.php:667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -667 +667 @@
+                                                                            // FIX: esc_html( $font_weight )   /* or esc_attr / wp_kses_post depending on context */
                                                                             <option value="<?php echo esc_attr($font_weight); ?>" <?php selected($sfm_settings['tooltip_font']['style'], $font_weight); ?>><?php echo esc_html($font_weight_label); ?></option>
```

### ⚫ XSS — `simple-floating-menu.php:686` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -686 +686 @@
+                                                                            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                                                             <option value="<?php echo esc_attr($key) ?>" <?php selected($sfm_settings['tooltip_font']['transform'], $key); ?>><?php echo esc_html($value); ?></option>
```

### ⚫ XSS — `simple-floating-menu.php:705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -705 +705 @@
+                                                                            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                                                             <option value="<?php echo esc_attr($key) ?>" <?php selected($sfm_settings['tooltip_font']['decoration'], $key); ?>><?php echo esc_html($value); ?></option>
```

### ⚫ XSS — `simple-floating-menu.php:719` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -719 +719 @@
+                                                                    // FIX: esc_html( $sfm_settings['tooltip_font'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                     <div class="range-input" value="<?php echo absint($sfm_settings['tooltip_font']['size']); ?>" data-min="10" data-max="60" data-step="1"></div>
```

### ⚫ XSS — `simple-floating-menu.php:720` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -720 +720 @@
+                                                                    // FIX: esc_html( $sfm_settings['tooltip_font'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                     <input class="range-input-selector" type="hidden" value="<?php echo absint($sfm_settings['tooltip_font']['size']); ?>" name="sfm_settings[tooltip_font][size]" />
```

### ⚫ XSS — `simple-floating-menu.php:733` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -733 +733 @@
+                                                                    // FIX: esc_html( $sfm_settings['tooltip_font'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                     <div class="range-input" value="<?php echo esc_attr($sfm_settings['tooltip_font']['line_height']); ?>" data-min="0.5" data-max="5" data-step="0.1"></div>
```

### ⚫ XSS — `simple-floating-menu.php:734` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -734 +734 @@
+                                                                    // FIX: esc_html( $sfm_settings['tooltip_font'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                     <input class="range-input-selector" type="hidden" value="<?php echo esc_attr($sfm_settings['tooltip_font']['line_height']); ?>" name="sfm_settings[tooltip_font][line_height]" />
```

### ⚫ XSS — `simple-floating-menu.php:747` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -747 +747 @@
+                                                                    // FIX: esc_html( $sfm_settings['tooltip_font'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                     <div class="range-input" value="<?php echo esc_attr($sfm_settings['tooltip_font']['letter_spacing']); ?>" data-min="-5" data-max="5" data-step="0.1"></div>
```

### ⚫ XSS — `simple-floating-menu.php:748` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -748 +748 @@
+                                                                    // FIX: esc_html( $sfm_settings['tooltip_font'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                     <input class="range-input-selector" type="hidden" value="<?php echo esc_attr($sfm_settings['tooltip_font']['letter_spacing']); ?>" name="sfm_settings[tooltip_font][letter_spacing]" />
```

### ⚫ XSS — `simple-floating-menu.php:766` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -766 +766 @@
+                                                // FIX: esc_html( $sfm_settings['top_offset'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . absint($sfm_settings['top_offset']) . '" data-min="0" data-max="200" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:767` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -767 +767 @@
+                                                // FIX: esc_html( $sfm_settings['top_offset'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-top-offset" type="hidden" value="' . absint($sfm_settings['top_offset']) . '" name="sfm_settings[top_offset]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:778` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -778 +778 @@
+                                                // FIX: esc_html( $sfm_settings['bottom_offset'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . absint($sfm_settings['bottom_offset']) . '" data-min="0" data-max="200" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -779 +779 @@
+                                                // FIX: esc_html( $sfm_settings['bottom_offset'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-bottom-offset" type="hidden" value="' . absint($sfm_settings['bottom_offset']) . '" name="sfm_settings[bottom_offset]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:790` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -790 +790 @@
+                                                // FIX: esc_html( $sfm_settings['left_offset'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . absint($sfm_settings['left_offset']) . '" data-min="0" data-max="200" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:791` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -791 +791 @@
+                                                // FIX: esc_html( $sfm_settings['left_offset'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-left-offset" type="hidden" value="' . absint($sfm_settings['left_offset']) . '" name="sfm_settings[left_offset]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -802 +802 @@
+                                                // FIX: esc_html( $sfm_settings['right_offset'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . esc_attr($sfm_settings['right_offset']) . '" data-min="0" data-max="200" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:803` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -803 +803 @@
+                                                // FIX: esc_html( $sfm_settings['right_offset'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-right-offset" type="hidden" value="' . esc_attr($sfm_settings['right_offset']) . '" name="sfm_settings[right_offset]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:818` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -818 +818 @@
+                                                // FIX: esc_html( $sfm_settings['button_spacing'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="range-input"  value="' . absint($sfm_settings['button_spacing']) . '" data-min="0" data-max="50" data-step="1"></div>';
```

### ⚫ XSS — `simple-floating-menu.php:819` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -819 +819 @@
+                                                // FIX: esc_html( $sfm_settings['button_spacing'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="range-input-selector sfm-button-spacing" type="hidden" value="' . absint($sfm_settings['button_spacing']) . '" name="sfm_settings[button_spacing]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:828` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -828 +828 @@
+                                                // FIX: esc_html( $sfm_settings['zindex'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<input class="sfm-z-index" type="text" value="' . absint($sfm_settings['zindex']) . '" name="sfm_settings[zindex]"/>';
```

### ⚫ XSS — `simple-floating-menu.php:1175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-floating-menu.php
+++ b/simple-floating-menu.php
@@ -1175 +1175 @@
+            // FIX: esc_html( $sfm_settings )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode($sfm_settings);
```

---

```
======================================
Round Summary

Target:          simple-floating-menu
Version:         1.3.3
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 35
Root Cause:      $sfm_settings = json_decode(file_get_contents($sfm_import_file), true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
