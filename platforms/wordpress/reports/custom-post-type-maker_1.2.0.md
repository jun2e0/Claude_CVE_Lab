# Vulnerability Scan Report — `custom-post-type-maker` v1.2.0

- Generated: 2026-08-19 12:00:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40bbd3395578c94b05edf9e83d97472f162de75608d442094c8ba5b80159316f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 6 |

## Findings (candidates / confirmed)

### 🟢 XSS — `class-cptm.php:1248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -1248 +1248 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $post_id, 'cptm_name', true );
```

### 🟢 XSS — `class-cptm.php:1254` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -1254 +1254 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $post_id, 'cptm_description', true );
```

### 🟢 XSS — `class-cptm.php:1295` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -1295 +1295 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $post_id, 'cptm_tax_name', true );
```

### ⚪ DESERIALIZE — `class-cptm.php:314` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -314 +314 @@
+					// FIX: json_decode($cptm_supports) OR unserialize($cptm_supports, ['allowed_classes' => false])
 					'cptm_supports'            => unserialize( $cptm_supports ),
```

### ⚪ DESERIALIZE — `class-cptm.php:315` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -315 +315 @@
+					// FIX: json_decode($cptm_builtin_taxonomies) OR unserialize($cptm_builtin_taxonomies, ['allowed_classes' => false])
 					'cptm_builtin_taxonomies'  => unserialize( $cptm_builtin_taxonomies ),
```

### ⚪ DESERIALIZE — `class-cptm.php:406` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -406 +406 @@
+					// FIX: json_decode($cptm_tax_post_types) OR unserialize($cptm_tax_post_types, ['allowed_classes' => false])
 					'cptm_tax_builtin_taxonomies'  => unserialize( $cptm_tax_post_types ),
```

### ⚪ DESERIALIZE — `class-cptm.php:522` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -522 +522 @@
+		// FIX: json_decode($cptm_supports) OR unserialize($cptm_supports, ['allowed_classes' => false])
 		$cptm_supports                 = isset( $values['cptm_supports'] ) ? unserialize( $values['cptm_supports'][0] ) : array();
```

### ⚪ DESERIALIZE — `class-cptm.php:535` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -535 +535 @@
+		// FIX: json_decode($cptm_builtin_taxonomies) OR unserialize($cptm_builtin_taxonomies, ['allowed_classes' => false])
 		$cptm_builtin_taxonomies            = isset( $values['cptm_builtin_taxonomies'] ) ? unserialize( $values['cptm_builtin_taxonomies'][0] ) : array();
```

### ⚪ DESERIALIZE — `class-cptm.php:882` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-cptm.php
+++ b/class-cptm.php
@@ -882 +882 @@
+		// FIX: json_decode($cptm_tax_post_types) OR unserialize($cptm_tax_post_types, ['allowed_classes' => false])
 		$cptm_tax_post_types      = isset( $values['cptm_tax_post_types'] ) ? unserialize( $values['cptm_tax_post_types'][0] ) : array();
```

---

```
======================================
Round Summary

Target:          custom-post-type-maker
Version:         1.2.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      echo get_post_meta( $post_id, 'cptm_name', true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
