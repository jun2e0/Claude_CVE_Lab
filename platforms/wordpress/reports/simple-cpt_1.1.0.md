# Vulnerability Scan Report — `simple-cpt` v1.1.0

- Generated: 2026-08-11 05:51:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0aa18756b9386fd7f9e3e9f46a9b536fe4bbe8b1a820f0c9bae185694bcb1823`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 6 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/class-simple-cpt-admin.php:546` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -546 +546 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( get_the_ID(), 'simple_cpt_name', true );
```

### 🟢 XSS — `admin/class-simple-cpt-admin.php:579` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -579 +579 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( get_the_ID(), 'simple_cpt_tax_name', true );
```

### 🟢 XSS — `admin/class-simple-cpt-admin.php:584` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -584 +584 @@
+// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 print_r($list);
```

### ⚪ DESERIALIZE — `admin/class-simple-cpt-admin.php:291` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -291 +291 @@
+		// FIX: json_decode($simple_cpt_supports) OR unserialize($simple_cpt_supports, ['allowed_classes' => false])
 		$simple_cpt_supports                 = isset( $meta['simple_cpt_supports'] ) ? unserialize( $meta['simple_cpt_supports'][0] ) : array();
```

### ⚪ DESERIALIZE — `admin/class-simple-cpt-admin.php:303` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -303 +303 @@
+		// FIX: json_decode($simple_cpt_builtin_tax) OR unserialize($simple_cpt_builtin_tax, ['allowed_classes' => false])
 		$simple_cpt_builtin_tax              = isset( $meta['simple_cpt_builtin_tax'] ) ? unserialize( $meta['simple_cpt_builtin_tax'][0] ) : array();
```

### ⚪ DESERIALIZE — `admin/class-simple-cpt-admin.php:333` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -333 +333 @@
+		// FIX: json_decode($simple_cpt_tax_post_types) OR unserialize($simple_cpt_tax_post_types, ['allowed_classes' => false])
 		$simple_cpt_tax_post_types      = isset( $values['simple_cpt_tax_post_types'] ) ? unserialize( $values['simple_cpt_tax_post_types'][0] ) : array();
```

### ⚪ DESERIALIZE — `admin/class-simple-cpt-admin.php:726` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -726 +726 @@
+					// FIX: json_decode($simple_cpt_supports) OR unserialize($simple_cpt_supports, ['allowed_classes' => false])
 					'simple_cpt_supports'            => unserialize( $simple_cpt_supports ),
```

### ⚪ DESERIALIZE — `admin/class-simple-cpt-admin.php:727` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -727 +727 @@
+					// FIX: json_decode($simple_cpt_builtin_tax) OR unserialize($simple_cpt_builtin_tax, ['allowed_classes' => false])
 					'simple_cpt_builtin_taxonomies'  => unserialize( $simple_cpt_builtin_tax ),
```

### ⚪ DESERIALIZE — `admin/class-simple-cpt-admin.php:818` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-simple-cpt-admin.php
+++ b/admin/class-simple-cpt-admin.php
@@ -818 +818 @@
+					// FIX: json_decode($simple_cpt_tax_post_types) OR unserialize($simple_cpt_tax_post_types, ['allowed_classes' => false])
 					'simple_cpt_tax_builtin_taxonomies'  => unserialize( $simple_cpt_tax_post_types ),
```

---

```
======================================
Round Summary

Target:          simple-cpt
Version:         1.1.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      echo get_post_meta( get_the_ID(), 'simple_cpt_name', true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
