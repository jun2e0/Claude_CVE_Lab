# Vulnerability Scan Report — `forms-3rdparty-integration` v1.8

- Generated: 2026-08-06 05:11:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `214efac46dc9c94f4305f4706eb7cd5b46c4148350558e9f8ed2bdd206a2354c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 5 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `3rd-parties/service_test.php:17` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/3rd-parties/service_test.php
+++ b/3rd-parties/service_test.php
@@ -17 +17 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 <?php print_r($_POST) ?>
```

### 🟠 XSS — `3rd-parties/service_test.php:23` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/3rd-parties/service_test.php
+++ b/3rd-parties/service_test.php
@@ -23 +23 @@
+// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 <?php print_r($_GET) ?>
```

### 🟡 XSS — `3rd-parties/service_test.php:27` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/3rd-parties/service_test.php
+++ b/3rd-parties/service_test.php
@@ -27 +27 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 print_r(array(
```

### 🟡 XSS — `3rd-parties/service_test.php:61` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/3rd-parties/service_test.php
+++ b/3rd-parties/service_test.php
@@ -61 +61 @@
+// FIX: esc_html( $headers )   /* or esc_attr / wp_kses_post depending on context */
 print_r($headers);
```

### 🟡 XSS — `plugin-ui.php:74` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-ui.php
+++ b/plugin-ui.php
@@ -74 +74 @@
+// FIX: esc_html( $P )   /* or esc_attr / wp_kses_post depending on context */
 <input id="dbg-debugmode" type="checkbox" class="checkbox" name="<?php echo $P?>[debug][mode][]" <?php echo $this->selected_input_array($debugOptions, 'mode', 'debug', 'checked'); ?> />
```

### 🟡 XSS — `plugin-ui.php:80` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-ui.php
+++ b/plugin-ui.php
@@ -80 +80 @@
+// FIX: esc_html( $P )   /* or esc_attr / wp_kses_post depending on context */
 <input id="dbg-fallback" type="checkbox" class="checkbox" name="<?php echo $P?>[debug][mode][]" <?php echo $this->selected_input_array($debugOptions, 'mode', 'log', 'checked'); ?> />
```

### 🟡 XSS — `plugin-ui.php:85` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-ui.php
+++ b/plugin-ui.php
@@ -85 +85 @@
+// FIX: esc_html( $P )   /* or esc_attr / wp_kses_post depending on context */
 <input id="dbg-full" type="checkbox" class="checkbox" name="<?php echo $P?>[debug][mode][]" <?php echo $this->selected_input_array($debugOptions, 'mode', 'full', 'checked'); ?> />
```

### ⚪ XSS — `3rd-parties/service_test.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/3rd-parties/service_test.php
+++ b/3rd-parties/service_test.php
@@ -20 +20 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <?php print_r(file_get_contents('php://input')) ?>
```

## Cross-verified false positives

### ⚫ XSS — `plugin-ui.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-ui.php
+++ b/plugin-ui.php
@@ -142 +142 @@
+// FIX: esc_html( $mkey )   /* or esc_attr / wp_kses_post depending on context */
 <input id="mthd-<?php echo $mkey, $eid?>" type="radio" class="radio" name="<?php echo $P?>[<?php echo $eid?>][method]" value="<?php echo esc_attr($mkey)?>" <?php checked($entity['method'], $mkey) ?> />
```

### ⚫ XSS — `plugin-ui.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-ui.php
+++ b/plugin-ui.php
@@ -247 +247 @@
+// FIX: esc_html( $eid )   /* or esc_attr / wp_kses_post depending on context */
 <textarea id="mapping-<?php echo $eid?>-<?php echo $pairNum?>b" class="text b" rows=<?php echo substr_count($pair[self::PARAM_3RD], "\n") + 1 ?> name="<?php echo $P?>[<?php echo $eid?>][mapping][<?php echo $pairNum?>][<?php echo self::PARAM_3RD ?>]"><?php echo esc_html($pair[self::PARAM_3RD])?></textarea>
```

### ⚫ LFI — `3rd-parties/service_test.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/3rd-parties/service_test.php
+++ b/3rd-parties/service_test.php
@@ -20 +20 @@
+// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 <?php print_r(file_get_contents('php://input')) ?>
```

---

```
======================================
Round Summary

Target:          forms-3rdparty-integration
Version:         1.8
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 3
Root Cause:      <?php print_r($_POST) ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
