# Vulnerability Scan Report — `ajax-search-lite` v4.14.4

- Generated: 2026-07-24 12:27:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ff42479b2b2b3dd0f6b9a6ce28b22dd09740c01a5fa5927f429cc702b3c834b8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/classes/actions/class-asl-cookies.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/classes/actions/class-asl-cookies.php
+++ b/includes/classes/actions/class-asl-cookies.php
@@ -53 +53 @@
+					// FIX: strip CR/LF and sanitize before header( $_GET['s'] )
 					setcookie('asl_phrase', wp_unslash($_GET['s']), time() + ( 30 * DAY_IN_SECONDS ), '/', $host, is_ssl() ); // phpcs:ignore
```

### 🟠 LFI — `src/server/Options/Routes/TaxonomyTermsRoute.php:78` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/server/Options/Routes/TaxonomyTermsRoute.php
+++ b/src/server/Options/Routes/TaxonomyTermsRoute.php
@@ -78 +78 @@
+					// FIX: use an allowlist; validate_file($term_ids) and restrict to a known base dir
 					'include'    => $term_ids,
```

### 🟢 XSS — `includes/classes/ajax/class-asl-search.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/classes/ajax/class-asl-search.php
+++ b/includes/classes/ajax/class-asl-search.php
@@ -52 +52 @@
+// FIX: esc_html( $custom_output )   /* or esc_attr / wp_kses_post depending on context */
 print $custom_output; // phpcs:ignore
```

### 🟢 XSS — `includes/classes/ajax/class-asl-search.php:115` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/classes/ajax/class-asl-search.php
+++ b/includes/classes/ajax/class-asl-search.php
@@ -115 +115 @@
+// FIX: esc_html( $final_output )   /* or esc_attr / wp_kses_post depending on context */
 print $final_output; // phpcs:ignore
```

### 🔵 XSS — `backend/settings.php:32` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/backend/settings.php
+++ b/backend/settings.php
@@ -32 +32 @@
+// FIX: esc_html( $_COOKIE['asl-accessibility'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="wpdreams" class='wpdreams wrap<?php echo isset($_COOKIE['asl-accessibility']) ? ' wd-accessible' : ''; ?>'>
```

### ⚪ XSS — `backend/sidebar.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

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
Version:         4.14.4
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      setcookie('asl_phrase', wp_unslash($_GET['s']), time() + ( 30 * DAY_IN_SECONDS )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
