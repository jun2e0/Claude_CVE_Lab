# Vulnerability Scan Report — `gutentor` v4.0.5

- Generated: 2026-07-28 01:33:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a645d0e1b55aafbcc3b566e5e58925b03d0ca0a47dc9f39c3706f04a75f1e82e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/tools/class-gutentor-self-api-handler.php:1882` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $request)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/tools/class-gutentor-self-api-handler.php
+++ b/includes/tools/class-gutentor-self-api-handler.php
@@ -1882 +1882 @@
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 			if ( $request->get_param( 'include' ) ) {
```

### 🟠 LFI — `includes/tools/class-gutentor-self-api-handler.php:1883` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $request)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/tools/class-gutentor-self-api-handler.php
+++ b/includes/tools/class-gutentor-self-api-handler.php
@@ -1883 +1883 @@
+				// FIX: use an allowlist; validate_file($term_args['include']) and restrict to a known base dir
 				$term_args['include'] = explode( ',', $request->get_param( 'include' ) );
```

### 🟢 LFI — `includes/functions/functions.php:1621` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $attr)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/functions/functions.php
+++ b/includes/functions/functions.php
@@ -1621 +1621 @@
+// FIX: use an allowlist; validate_file($attr['include']) and restrict to a known base dir
 if ( isset( $attr['include'] ) && $attr['include'] ) {
```

### 🟢 LFI — `includes/functions/functions.php:1625` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $attr)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/functions/functions.php
+++ b/includes/functions/functions.php
@@ -1625 +1625 @@
+// FIX: use an allowlist; validate_file($query_args['include']) and restrict to a known base dir
 $query_args['include'] = $attr['include'];
```

### 🟢 HEADER_INJECTION — `includes/tools/class-gutentor-self-api-handler.php:2759` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $request)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/tools/class-gutentor-self-api-handler.php
+++ b/includes/tools/class-gutentor-self-api-handler.php
@@ -2759 +2759 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) $total_posts );
```

## Cross-verified false positives

### ⚫ XSS — `includes/pro/gutentor-pro-init.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pro/gutentor-pro-init.php
+++ b/includes/pro/gutentor-pro-init.php
@@ -127 +127 @@
+        // FIX: esc_html( $_GET['g-message'] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html( wp_unslash( $_GET['g-message'] ) ); ?></p>
```

### ⚫ SQLI — `includes/tools/class-gutentor-self-api-handler.php:2999` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tools/class-gutentor-self-api-handler.php
+++ b/includes/tools/class-gutentor-self-api-handler.php
@@ -2999 +2999 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $normal_meta )   /* never interpolate raw */
 			$normal_meta = $wpdb->get_col( $wpdb->prepare( $query, $post_type ) );
```

---

```
======================================
Round Summary

Target:          gutentor
Version:         4.0.5
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      if ( $request->get_param( 'include' ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
