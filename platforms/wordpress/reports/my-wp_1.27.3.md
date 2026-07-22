# Vulnerability Scan Report — `my-wp` v1.27.3

- Generated: 2026-07-22 07:11:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ff511b3df1b21818f268e9974fa15037f359238b5fdd66808cc13aa02dcacfb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `controller/abstract.controller.list.module.php:884` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controller/abstract.controller.list.module.php
+++ b/controller/abstract.controller.list.module.php
@@ -884 +884 @@
+// FIX: esc_html( $custom_search_filter_field['html'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $custom_search_filter_field['html']; ?>
```

### 🟡 XSS — `controller/abstract.controller.list.module.php:910` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controller/abstract.controller.list.module.php
+++ b/controller/abstract.controller.list.module.php
@@ -910 +910 @@
+// FIX: esc_html( $custom_search_filter_field['description'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $custom_search_filter_field['description']; ?>
```

### 🟡 DESERIALIZE — `setting/abstract.setting.bulk.module.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/setting/abstract.setting.bulk.module.php
+++ b/setting/abstract.setting.bulk.module.php
@@ -83 +83 @@
+// FIX: json_decode($bulk_fields[ $bulk_key ]) OR unserialize($bulk_fields[ $bulk_key ], ['allowed_classes' => false])
 $bulk_fields[ $bulk_key ] = maybe_unserialize( stripslashes_deep( $bulk_value ) );
```

## Cross-verified false positives

### ⚫ XSS — `setting/modules/mywp.setting.debug.find-option.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/setting/modules/mywp.setting.debug.find-option.php
+++ b/setting/modules/mywp.setting.debug.find-option.php
@@ -118 +118 @@
+      // FIX: esc_html( $current_find_option_name )   /* or esc_attr / wp_kses_post depending on context */
       <input type="text" class="regular-text" id="request-find-option-name" value="<?php echo esc_attr( self::$current_find_option_name ); ?>" />
```

---

```
======================================
Round Summary

Target:          my-wp
Version:         1.27.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      <?php echo $custom_search_filter_field['html']; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
