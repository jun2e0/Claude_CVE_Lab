# Vulnerability Scan Report — `relevanssi` v4.27.2

- Generated: 2026-07-30 01:13:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `890f9307ed109988c957af608436be77be97162391abeacf64d7e01c9533d589`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 13 |

> Knowledge base has 13 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `lib/interface.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/interface.php
+++ b/lib/interface.php
@@ -279 +279 @@
+// FIX: use an allowlist; validate_file($current_tab['require']) and restrict to a known base dir
 if ( $current_tab['require'] ) {
```

### ⚫ SQLI — `lib/user-searches.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/lib/user-searches.php
+++ b/lib/user-searches.php
@@ -68 +68 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data        = $wpdb->get_results( $data_query ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `lib/user-searches.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/user-searches.php
+++ b/lib/user-searches.php
@@ -108 +108 @@
+// FIX: esc_html( $source_select )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $source_select; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### ⚫ SQLI — `lib/common.php:1909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/lib/common.php
+++ b/lib/common.php
@@ -1909 +1909 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $custom_fields )   /* never interpolate raw */
 $custom_fields = $wpdb->get_col(
```

### ⚫ SQLI — `lib/common.php:1918` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/lib/common.php
+++ b/lib/common.php
@@ -1918 +1918 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $custom_fields )   /* never interpolate raw */
 $custom_fields = $wpdb->get_col(
```

### ⚫ XSS — `lib/debug.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $array_value)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/lib/debug.php
+++ b/lib/debug.php
@@ -68 +68 @@
+// FIX: esc_html( $array_value )   /* or esc_attr / wp_kses_post depending on context */
 print_r( $array_value ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### ⚫ RCE — `lib/interface.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/interface.php
+++ b/lib/interface.php
@@ -282 +282 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $current_tab['callback'] ) + allowlist
 call_user_func( $current_tab['callback'] );
```

### ⚫ SQLI — `lib/search.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $args)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/lib/search.php
+++ b/lib/search.php
@@ -248 +248 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $matches )   /* never interpolate raw */
 $matches = $wpdb->get_results( $query ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `lib/stopwords.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $term)]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/lib/stopwords.php
+++ b/lib/stopwords.php
@@ -157 +157 @@
+// FIX: esc_html( $verbose )   /* or esc_attr / wp_kses_post depending on context */
 $verbose && $success && printf(
```

### ⚫ XSS — `lib/stopwords.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $term)]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/lib/stopwords.php
+++ b/lib/stopwords.php
@@ -166 +166 @@
+// FIX: esc_html( $verbose )   /* or esc_attr / wp_kses_post depending on context */
 $verbose && ! $success && printf(
```

### ⚫ XSS — `lib/interface.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/interface.php
+++ b/lib/interface.php
@@ -170 +170 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	printf( "<input type='hidden' name='rlv_tab' value='%s' />", esc_attr( $active_tab ) );
```

### ⚫ XSS — `lib/interface.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/interface.php
+++ b/lib/interface.php
@@ -266 +266 @@
+			// FIX: esc_html( $tab['slug'] )   /* or esc_attr / wp_kses_post depending on context */
 			class="nav-tab <?php echo esc_attr( $tab['slug'] === $active_tab ? 'nav-tab-active' : '' ); ?>">
```

### ⚫ XSS — `lib/user-searches.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/user-searches.php
+++ b/lib/user-searches.php
@@ -142 +142 @@
+					// FIX: esc_html( $from )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo intval( relevanssi_nothing_found_queries( $from, $to, $source ) ); ?>
```

---

```
======================================
Round Summary

Target:          relevanssi
Version:         4.27.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 13
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
