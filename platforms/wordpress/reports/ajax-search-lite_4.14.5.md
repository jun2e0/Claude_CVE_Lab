# Vulnerability Scan Report — `ajax-search-lite` v4.14.5

- Generated: 2026-09-03 04:59:04Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d88c671a7b25ee63e2f78ad9703593be0047f05bf5a9f847140082b0ebce338`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 9 |

> Knowledge base has 15 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `includes/classes/actions/class-asl-cookies.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/classes/actions/class-asl-cookies.php
+++ b/includes/classes/actions/class-asl-cookies.php
@@ -53 +53 @@
+					// FIX: strip CR/LF and sanitize before header( $_GET['s'] )
 					setcookie('asl_phrase', wp_unslash($_GET['s']), time() + ( 30 * DAY_IN_SECONDS ), '/', $host, is_ssl() ); // phpcs:ignore
```

### ⚫ XSS — `includes/classes/ajax/class-asl-search.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/classes/ajax/class-asl-search.php
+++ b/includes/classes/ajax/class-asl-search.php
@@ -52 +52 @@
+// FIX: esc_html( $custom_output )   /* or esc_attr / wp_kses_post depending on context */
 print $custom_output; // phpcs:ignore
```

### ⚫ XSS — `includes/classes/ajax/class-asl-search.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/classes/ajax/class-asl-search.php
+++ b/includes/classes/ajax/class-asl-search.php
@@ -115 +115 @@
+// FIX: esc_html( $final_output )   /* or esc_attr / wp_kses_post depending on context */
 print $final_output; // phpcs:ignore
```

### ⚫ XXE — `src/server/Analytics/AnalyticsRoute.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/src/server/Analytics/AnalyticsRoute.php
+++ b/src/server/Analytics/AnalyticsRoute.php
@@ -59 +59 @@
+			// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 			$options->setArgs($params)->save()->load();
```

### ⚫ XXE — `src/server/Compatibility/CompatibilityRoute.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/src/server/Compatibility/CompatibilityRoute.php
+++ b/src/server/Compatibility/CompatibilityRoute.php
@@ -59 +59 @@
+			// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 			$orm    = CompatibilityOptions::instance()->setArgs( $params )->save()->load();
```

### ⚫ LFI — `src/server/Options/Routes/TaxonomyTermsRoute.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/server/Options/Routes/TaxonomyTermsRoute.php
+++ b/src/server/Options/Routes/TaxonomyTermsRoute.php
@@ -78 +78 @@
+					// FIX: use an allowlist; validate_file($term_ids) and restrict to a known base dir
 					'include'    => $term_ids,
```

### ⚫ XSS — `includes/classes/ajax/class-asl-search.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/ajax/class-asl-search.php
+++ b/includes/classes/ajax/class-asl-search.php
@@ -103 +103 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 print wp_json_encode($response); // phpcs:ignore
```

### ⚫ XSS — `backend/settings.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/backend/settings.php
+++ b/backend/settings.php
@@ -32 +32 @@
+// FIX: esc_html( $_COOKIE['asl-accessibility'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="wpdreams" class='wpdreams wrap<?php echo isset($_COOKIE['asl-accessibility']) ? ' wd-accessible' : ''; ?>'>
```

### ⚫ XSS — `backend/sidebar.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/backend/sidebar.php
+++ b/backend/sidebar.php
@@ -7 +7 @@
+	// FIX: esc_html( $_COOKIE['asl-accessibility'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="wd-accessible-switch" href="#"><?php echo isset($_COOKIE['asl-accessibility']) ? 'DISABLE ACCESSIBILITY' : 'ENABLE ACCESSIBILITY'; ?></a>
```

---

```
======================================
Round Summary

Target:          ajax-search-lite
Version:         4.14.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 9
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
