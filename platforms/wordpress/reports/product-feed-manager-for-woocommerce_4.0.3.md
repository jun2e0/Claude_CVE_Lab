# Vulnerability Scan Report — `product-feed-manager-for-woocommerce` v4.0.3

- Generated: 2026-07-17 16:52:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `42ff3518c85d105b3c637a73fe5d7dc479fa7e3d3b492e1c614ab15ed8974e91`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 23 |
| 🔵 inconclusive_authgated | 9 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/data/class-convpfm-ajax-file.php:1539` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-convpfm-ajax-file.php
+++ b/includes/data/class-convpfm-ajax-file.php
@@ -1539 +1539 @@
+// FIX: esc_html( $tikTokData )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(array("error" => false, "data" => $tikTokData));
```

### 🟡 LFI — `includes/setup/GenerateFile/activator.php:85` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/activator.php
+++ b/includes/setup/GenerateFile/activator.php
@@ -85 +85 @@
+// FIX: use an allowlist; validate_file($channel_data['fields']) and restrict to a known base dir
 require plugin_dir_path(__FILE__) . '/classes/channels/class-' . $channel_data['fields'] . '.php';
```

### 🟡 XSS — `includes/setup/GenerateFile/class-add-filter.php:282` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -282 +282 @@
+// FIX: esc_html( $rule_key )   /* or esc_attr / wp_kses_post depending on context */
 <td class="text-center p-1"><input type="hidden" name="rules[<?php echo "$rule_key"; ?>][rowCount]" value="<?php echo "$rule_key"; ?>"><input type="checkbox" name="record" class="checkbox-field text-center p-1"></td>
```

### 🟡 XSS — `includes/setup/GenerateFile/class-add-filter.php:282` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -282 +282 @@
+// FIX: esc_html( $rule_key )   /* or esc_attr / wp_kses_post depending on context */
 <td class="text-center p-1"><input type="hidden" name="rules[<?php echo "$rule_key"; ?>][rowCount]" value="<?php echo "$rule_key"; ?>"><input type="checkbox" name="record" class="checkbox-field text-center p-1"></td>
```

### 🟡 XSS — `includes/setup/GenerateFile/class-add-filter.php:284` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -284 +284 @@
+// FIX: esc_html( $rule_key )   /* or esc_attr / wp_kses_post depending on context */
 <select name="rules[<?php echo "$rule_key"; ?>][attribute]" class="select-field filter-option">
```

### 🟡 XSS — `includes/setup/GenerateFile/class-add-filter.php:298` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -298 +298 @@
+// FIX: esc_html( $rule_key )   /* or esc_attr / wp_kses_post depending on context */
 <select name="rules[<?php echo "$rule_key"; ?>][condition]" class="select-field filter-condition">
```

### 🟡 XSS — `includes/setup/GenerateFile/class-add-filter.php:364` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -364 +364 @@
+// FIX: esc_html( $rule_key )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" id="rulevalue" name="rules[<?php echo "$rule_key"; ?>][criteria]" class="input-field-large filter-value" value='<?php print $criteria; ?>'>
```

### 🟡 XSS — `includes/setup/GenerateFile/class-add-filter.php:364` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -364 +364 @@
+// FIX: esc_html( $rule_key )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" id="rulevalue" name="rules[<?php echo "$rule_key"; ?>][criteria]" class="input-field-large filter-value" value='<?php print $criteria; ?>'>
```

### 🟡 XSS — `includes/setup/GenerateFile/class-add-filter.php:368` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -368 +368 @@
+// FIX: esc_html( $rule_key )   /* or esc_attr / wp_kses_post depending on context */
 <select name="rules[<?php echo "$rule_key"; ?>][than]" class="select-field filter-then">
```

### 🟡 LFI — `includes/setup/GenerateFile/class-attribute-mapping.php:65` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -65 +65 @@
+// FIX: use an allowlist; validate_file($channel_data['fields']) and restrict to a known base dir
 require plugin_dir_path(__FILE__) . '/classes/channels/class-' . $channel_data['fields'] . '.php';
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:363` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -363 +363 @@
+// FIX: esc_html( $c )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input class='attr-prefix' type='text' name='attributes[$c][prefix]' value='$currency' class='input-field-medium'>";
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:407` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -407 +407 @@
+// FIX: esc_html( $attribute_key )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="rowCount <?php echo "$attribute_key"; ?>" class="convpfm-attribute-row"
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:410` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -410 +410 @@
+// FIX: esc_html( $attribute_key )   /* or esc_attr / wp_kses_post depending on context */
 name="attributes[<?php echo "$attribute_key"; ?>][rowCount]"
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:411` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -411 +411 @@
+// FIX: esc_html( $attribute_key )   /* or esc_attr / wp_kses_post depending on context */
 value="<?php echo "$attribute_key"; ?>">
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:415` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -415 +415 @@
+// FIX: esc_html( $attribute_key )   /* or esc_attr / wp_kses_post depending on context */
 <select name="attributes[<?php echo "$attribute_key"; ?>][attribute]"
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:418` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -418 +418 @@
+// FIX: esc_html( $attribute_array[attribute] )   /* or esc_attr / wp_kses_post depending on context */
 echo "<option value=\"$attribute_array[attribute]\">$attribute_array[attribute]</option>";
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:424` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -424 +424 @@
+// FIX: esc_html( $attribute_key )   /* or esc_attr / wp_kses_post depending on context */
 name="attributes[<?php echo "$attribute_key"; ?>][prefix]"
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:425` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -425 +425 @@
+// FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
 class="input-field-medium" value="<?php echo "$prefix"; ?>">
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:431` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -431 +431 @@
+// FIX: esc_html( $attribute_key )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input type=\"text\" name=\"attributes[$attribute_key][mapfrom]\" class=\"input-field-midsmall\" value=\"$attribute_array[mapfrom]\"><input type=\"hidden\" name=\"attributes[$attribute_key][static_value]\" value=\"true\">";
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:434` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -434 +434 @@
+// FIX: esc_html( $attribute_key )   /* or esc_attr / wp_kses_post depending on context */
 <select name="attributes[<?php echo "$attribute_key"; ?>][mapfrom]"
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:453` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -453 +453 @@
+// FIX: esc_html( $attribute_key )   /* or esc_attr / wp_kses_post depending on context */
 name="attributes[<?php echo "$attribute_key"; ?>][suffix]"
```

### 🟡 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:454` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -454 +454 @@
+// FIX: esc_html( $suffix )   /* or esc_attr / wp_kses_post depending on context */
 class="input-field-medium" value="<?php echo "$suffix"; ?>">
```

### 🟡 XSS — `includes/setup/GenerateFile/class-category-mapping.php:284` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-category-mapping.php
+++ b/includes/setup/GenerateFile/class-category-mapping.php
@@ -284 +284 @@
+// FIX: esc_html( $prev_mapped )   /* or esc_attr / wp_kses_post depending on context */
 echo convpfm_hierarchical_term_tree(0, $prev_mapped);
```

### 🔵 XSS — `includes/setup/GenerateFile/class-add-filter.php:398` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -398 +398 @@
+                                    // FIX: esc_html( $project[channel_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" id="channel_hash" name="channel_hash" value="<?php echo "$project[channel_hash]"; ?>">
```

### 🔵 XSS — `includes/setup/GenerateFile/class-add-filter.php:402` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -402 +402 @@
+                                        // FIX: esc_html( $project[project_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="project_hash" value="<?php echo "$project[project_hash]"; ?>">
```

### 🔵 XSS — `includes/setup/GenerateFile/class-add-filter.php:409` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-add-filter.php
+++ b/includes/setup/GenerateFile/class-add-filter.php
@@ -409 +409 @@
+                                        // FIX: esc_html( $project[project_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="project_hash" value="<?php echo "$project[project_hash]"; ?>">
```

### 🔵 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:466` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -466 +466 @@
+                                    // FIX: esc_html( $project[channel_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                     value="<?php echo "$project[channel_hash]"; ?>">
```

### 🔵 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:471` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -471 +471 @@
+                                        // FIX: esc_html( $project[project_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                         value="<?php echo "$project[project_hash]"; ?>">
```

### 🔵 XSS — `includes/setup/GenerateFile/class-attribute-mapping.php:484` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-attribute-mapping.php
+++ b/includes/setup/GenerateFile/class-attribute-mapping.php
@@ -484 +484 @@
+                                        // FIX: esc_html( $project[project_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                         value="<?php echo "$project[project_hash]"; ?>">
```

### 🔵 XSS — `includes/setup/GenerateFile/class-category-mapping.php:293` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-category-mapping.php
+++ b/includes/setup/GenerateFile/class-category-mapping.php
@@ -293 +293 @@
+                                // FIX: esc_html( $project[channel_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="hidden" id="channel_hash" name="channel_hash" value="<?php echo "$project[channel_hash]"; ?>">
```

### 🔵 XSS — `includes/setup/GenerateFile/class-category-mapping.php:298` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-category-mapping.php
+++ b/includes/setup/GenerateFile/class-category-mapping.php
@@ -298 +298 @@
+                                    // FIX: esc_html( $project[project_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" id="project_hash" name="project_hash" value="<?php echo "$project[project_hash]"; ?>">
```

### 🔵 XSS — `includes/setup/GenerateFile/class-category-mapping.php:304` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/GenerateFile/class-category-mapping.php
+++ b/includes/setup/GenerateFile/class-category-mapping.php
@@ -304 +304 @@
+                                    // FIX: esc_html( $project[project_hash] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" id="project_hash" name="project_hash" value="<?php echo "$project[project_hash]"; ?>">
```

### ⚪ LFI — `includes/data/class-convpfm-ajax-file.php:1015` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-convpfm-ajax-file.php
+++ b/includes/data/class-convpfm-ajax-file.php
@@ -1015 +1015 @@
+            // FIX: use an allowlist; validate_file($_POST['include']) and restrict to a known base dir
             "include_product" => esc_sql($_POST['include']),
```

### ⚪ LFI — `includes/data/class-convpfm-ajax-file.php:1016` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-convpfm-ajax-file.php
+++ b/includes/data/class-convpfm-ajax-file.php
@@ -1016 +1016 @@
+            // FIX: use an allowlist; validate_file($_POST['include']) and restrict to a known base dir
             "exclude_product" => $_POST['include'] == '' ? esc_sql($_POST['exclude']) : '',
```

### ⚪ LFI — `includes/data/class-convpfm-ajax-file.php:1850` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-convpfm-ajax-file.php
+++ b/includes/data/class-convpfm-ajax-file.php
@@ -1850 +1850 @@
+          // FIX: use an allowlist; validate_file($include[]) and restrict to a known base dir
           $include[] = $_POST['product_ids'];
```

### ⚪ LFI — `includes/data/class-convpfm-ajax-file.php:1857` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-convpfm-ajax-file.php
+++ b/includes/data/class-convpfm-ajax-file.php
@@ -1857 +1857 @@
+          // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
           array_push($include, $_POST['product_ids']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/setup/GenerateFile/activator.php:847` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:convpfm_add_cat_mapping`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax convpfm_add_cat_mapping() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/helper/class-convpfm-onboarding-helper.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/helper/class-convpfm-onboarding-helper.php
+++ b/admin/helper/class-convpfm-onboarding-helper.php
@@ -67 +67 @@
+        // FIX: esc_html( $api_obj )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($api_obj->getGoogleAdsAccountList($_POST));
```

### ⚫ XSS — `admin/helper/class-convpfm-onboarding-helper.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/helper/class-convpfm-onboarding-helper.php
+++ b/admin/helper/class-convpfm-onboarding-helper.php
@@ -82 +82 @@
+        // FIX: esc_html( $customApiObj )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($customApiObj->createGoogleAdsAccount($_POST));
```

### ⚫ XSS — `admin/helper/class-convpfm-onboarding-helper.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/helper/class-convpfm-onboarding-helper.php
+++ b/admin/helper/class-convpfm-onboarding-helper.php
@@ -104 +104 @@
+        // FIX: esc_html( $api_obj )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($api_obj->listMerchantCenterAccount($_POST));
```

### ⚫ XSS — `admin/helper/class-convpfm-onboarding-helper.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/helper/class-convpfm-onboarding-helper.php
+++ b/admin/helper/class-convpfm-onboarding-helper.php
@@ -127 +127 @@
+        // FIX: esc_html( $api_obj )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($api_obj->saveMechantData($_POST));
```

### ⚫ XSS — `admin/helper/class-convpfm-onboarding-helper.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/helper/class-convpfm-onboarding-helper.php
+++ b/admin/helper/class-convpfm-onboarding-helper.php
@@ -146 +146 @@
+        // FIX: esc_html( $api_obj )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($api_obj->linkGoogleAdsToMerchantCenter($_POST));
```

### ⚫ XSS — `admin/partials/class-convpfm-mmcsettings.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-convpfm-mmcsettings.php
+++ b/admin/partials/class-convpfm-mmcsettings.php
@@ -202 +202 @@
+                    // FIX: esc_html( $_GET['feedType'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" id="feedType" name="feedType" value="<?php echo isset($_GET['feedType']) && $_GET['feedType'] != '' ? esc_attr(sanitize_text_field(wp_unslash($_GET['feedType']))) : '' ?>" />
```

### ⚫ XSS — `admin/partials/class-convpfm-msmerchant-settings.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-convpfm-msmerchant-settings.php
+++ b/admin/partials/class-convpfm-msmerchant-settings.php
@@ -168 +168 @@
+// FIX: esc_html( $_GET['feedType'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="feedType" name="feedType" value="<?php echo isset($_GET['feedType']) && $_GET['feedType'] != '' ? esc_attr(sanitize_text_field(wp_unslash($_GET['feedType']))) : '' ?>" />
```

### ⚫ XSS — `includes/data/class-convpfm-ajax-file.php:2099` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-convpfm-ajax-file.php
+++ b/includes/data/class-convpfm-ajax-file.php
@@ -2099 +2099 @@
+        // FIX: esc_html( $customApiObj )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($customApiObj->createMerchantAccount($_POST));
```

### ⚫ XSS — `includes/setup/convpfm_pmax.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/setup/convpfm_pmax.php
+++ b/includes/setup/convpfm_pmax.php
@@ -177 +177 @@
+    // FIX: esc_html( $_GET['cid'] )   /* or esc_attr / wp_kses_post depending on context */
     class="container-fluid px-50 mt-4 w-96 campaignTableDiv <?php echo isset($_GET['cid']) && sanitize_text_field(wp_unslash($_GET['cid'])) != '' ? 'd-none' : '' ?> ">
```

### ⚫ XSS — `includes/setup/convpfm_pmax.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/setup/convpfm_pmax.php
+++ b/includes/setup/convpfm_pmax.php
@@ -318 +318 @@
+    // FIX: esc_html( $_GET['cid'] )   /* or esc_attr / wp_kses_post depending on context */
     class="container-fluid mt-4 w-96 createCampaignDiv <?php echo isset($_GET['cid']) && sanitize_text_field(wp_unslash($_GET['cid'])) != '' ? '' : 'd-none' ?>">
```

### ⚫ XSS — `includes/setup/convpfm_pmax.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/setup/convpfm_pmax.php
+++ b/includes/setup/convpfm_pmax.php
@@ -350 +350 @@
+                                        // FIX: esc_html( $_GET['cid'] )   /* or esc_attr / wp_kses_post depending on context */
                                         value="All Product" <?php echo isset($_GET['cid']) && sanitize_text_field(wp_unslash($_GET['cid'])) != '' ? '' : 'checked' ?>>
```

### ⚫ XSS — `includes/setup/convpfm_pmax.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/setup/convpfm_pmax.php
+++ b/includes/setup/convpfm_pmax.php
@@ -357 +357 @@
+                                        // FIX: esc_html( $_GET['cid'] )   /* or esc_attr / wp_kses_post depending on context */
                                         id="specific_feeds" value="Feeds" <?php echo isset($_GET['cid']) && sanitize_text_field(wp_unslash($_GET['cid'])) != '' ? 'checked' : '' ?>>
```

### ⚫ XSS — `includes/setup/convpfm_pmax.php:365` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/setup/convpfm_pmax.php
+++ b/includes/setup/convpfm_pmax.php
@@ -365 +365 @@
+                                    // FIX: esc_html( $_GET['cid'] )   /* or esc_attr / wp_kses_post depending on context */
                                     aria-labelledby="dropdownMenuButton" <?php echo isset($_GET['cid']) && sanitize_text_field(wp_unslash($_GET['cid'])) != '' ? '' : 'disabled' ?>>
```

---

```
======================================
Round Summary

Target:          product-feed-manager-for-woocommerce
Version:         4.0.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      37  FalsePositives(x-verified): 13
Root Cause:      echo wp_json_encode(array("error" => false, "data" => $tikTokData));
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
