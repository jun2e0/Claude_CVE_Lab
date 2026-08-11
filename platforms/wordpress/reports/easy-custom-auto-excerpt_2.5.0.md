# Vulnerability Scan Report — `easy-custom-auto-excerpt` v2.5.0

- Generated: 2026-08-11 05:56:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d4da48b25fe4bc7665d86b1c3ed763bdeeb7e37e8f36c55fcc119512d4a8de5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 13 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `default.php:157` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -157 +157 @@
+// FIX: json_decode($options['home_post_type']) OR unserialize($options['home_post_type'], ['allowed_classes' => false])
 $options['home_post_type'] = unserialize( $options['home_post_type'] );
```

### 🟢 DESERIALIZE — `default.php:162` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -162 +162 @@
+// FIX: json_decode($options['home_category']) OR unserialize($options['home_category'], ['allowed_classes' => false])
 $options['home_category'] = unserialize( $options['home_category'] );
```

### 🟢 DESERIALIZE — `default.php:177` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -177 +177 @@
+// FIX: json_decode($options['frontpage_post_type']) OR unserialize($options['frontpage_post_type'], ['allowed_classes' => false])
 $options['frontpage_post_type'] = unserialize( $options['frontpage_post_type'] );
```

### 🟢 DESERIALIZE — `default.php:182` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -182 +182 @@
+// FIX: json_decode($options['frontpage_category']) OR unserialize($options['frontpage_category'], ['allowed_classes' => false])
 $options['frontpage_category'] = unserialize( $options['frontpage_category'] );
```

### 🟢 DESERIALIZE — `default.php:197` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -197 +197 @@
+// FIX: json_decode($options['archive_post_type']) OR unserialize($options['archive_post_type'], ['allowed_classes' => false])
 $options['archive_post_type'] = unserialize( $options['archive_post_type'] );
```

### 🟢 DESERIALIZE — `default.php:202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -202 +202 @@
+// FIX: json_decode($options['archive_category']) OR unserialize($options['archive_category'], ['allowed_classes' => false])
 $options['archive_category'] = unserialize( $options['archive_category'] );
```

### 🟢 DESERIALIZE — `default.php:217` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -217 +217 @@
+// FIX: json_decode($options['search_post_type']) OR unserialize($options['search_post_type'], ['allowed_classes' => false])
 $options['search_post_type'] = unserialize( $options['search_post_type'] );
```

### 🟢 DESERIALIZE — `default.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -222 +222 @@
+// FIX: json_decode($options['search_category']) OR unserialize($options['search_category'], ['allowed_classes' => false])
 $options['search_category'] = unserialize( $options['search_category'] );
```

### 🟢 DESERIALIZE — `default.php:237` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -237 +237 @@
+// FIX: json_decode($options['excerpt_in_page_advanced']) OR unserialize($options['excerpt_in_page_advanced'], ['allowed_classes' => false])
 $options['excerpt_in_page_advanced'] = unserialize( $options['excerpt_in_page_advanced'] );
```

### 🟢 DESERIALIZE — `default.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -242 +242 @@
+// FIX: json_decode($options['advanced_page']) OR unserialize($options['advanced_page'], ['allowed_classes' => false])
 $options['advanced_page'] = unserialize( $options['advanced_page'] );
```

### 🟢 DESERIALIZE — `default.php:247` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -247 +247 @@
+// FIX: json_decode($page_post_type) OR unserialize($page_post_type, ['allowed_classes' => false])
 $page_post_type = unserialize( $options['page_post_type'] );
```

### 🟢 DESERIALIZE — `default.php:261` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $options)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/default.php
+++ b/default.php
@@ -261 +261 @@
+// FIX: json_decode($page_category) OR unserialize($page_category, ['allowed_classes' => false])
 $page_category = unserialize( $options['page_category'] );
```

### 🟢 OPTIONS_WRITE — `options-page.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -222 +222 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tonjoo_ecae_options', $new_opt['tonjoo_ecae_options'] );
```

## Cross-verified false positives

### ⚫ XSS — `ajax.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -81 +81 @@
+	// FIX: esc_html( $custom_css )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_textarea( $custom_css );
```

---

```
======================================
Round Summary

Target:          easy-custom-auto-excerpt
Version:         2.5.0
Finding:         deserialize via unserialize
Status:          likely_true_positive_dataflow
Candidates:      13  FalsePositives(x-verified): 1
Root Cause:      $options['home_post_type'] = unserialize( $options['home_post_type'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
