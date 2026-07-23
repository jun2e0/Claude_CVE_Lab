# Vulnerability Scan Report — `woocommerce-pos` v1.9.10

- Generated: 2026-07-23 05:11:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f19e5a4ab4c085f85df85ebc020b2fd335f76fb1d5a69c3277a5aebfdc7f8c63`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `includes/API/Taxes_Controller.php:232` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/API/Taxes_Controller.php
+++ b/includes/API/Taxes_Controller.php
@@ -232 +232 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results = $modified_after ? array() : $wpdb->get_results(
```

### 🟢 HEADER_INJECTION — `includes/API/Logs.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/API/Logs.php
+++ b/includes/API/Logs.php
@@ -139 +139 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (string) $total );
```

### 🟢 HEADER_INJECTION — `includes/API/Templates_Controller.php:438` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/API/Templates_Controller.php
+++ b/includes/API/Templates_Controller.php
@@ -438 +438 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (string) $total_items );
```

### 🟢 LFI — `includes/Templates.php:445` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $template_id/$type)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Templates.php
+++ b/includes/Templates.php
@@ -445 +445 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 'content'           => file_get_contents( $file_path ),
```

### 🔵 LFI — `includes/API.php:435` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/API.php
+++ b/includes/API.php
@@ -435 +435 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = $request->get_param( 'include' );
```

### 🔵 LFI — `includes/API.php:436` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/API.php
+++ b/includes/API.php
@@ -436 +436 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		if ( $include ) {
```

### 🔵 LFI — `includes/API.php:437` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/API.php
+++ b/includes/API.php
@@ -437 +437 @@
+			// FIX: use an allowlist; validate_file($processed_include) and restrict to a known base dir
 			$processed_include = $this->shorten_param_array( $include, $max_length );
```

---

```
======================================
Round Summary

Target:          woocommerce-pos
Version:         1.9.10
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $results = $modified_after ? array() : $wpdb->get_results(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
