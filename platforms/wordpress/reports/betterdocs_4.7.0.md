# Vulnerability Scan Report — `betterdocs` v4.7.0

- Generated: 2026-07-26 06:42:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `78adc96d2c6ec3add8de6a845498920afadcb1a03f1f1ba50019305784165fdf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/REST/SampleDocs.php:346` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/REST/SampleDocs.php
+++ b/includes/REST/SampleDocs.php
@@ -346 +346 @@
+				// FIX: use an allowlist; validate_file($scope['include']) and restrict to a known base dir
 				'topics'         => $scope['include'],
```

### 🟠 LFI — `includes/REST/WooProductFAQ.php:134` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/REST/WooProductFAQ.php
+++ b/includes/REST/WooProductFAQ.php
@@ -134 +134 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = array_filter( array_map( 'intval', explode( ',', (string) $request->get_param( 'include' ) ) ) );
```

### 🟡 LFI — `includes/Editors/BlockEditor/StyleHandler.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Editors/BlockEditor/StyleHandler.php
+++ b/includes/Editors/BlockEditor/StyleHandler.php
@@ -115 +115 @@
+// FIX: use an allowlist; validate_file($existingCss) and restrict to a known base dir
 $existingCss = file_get_contents( $editSiteCssPath );
```

### 🟢 LFI — `includes/REST/WooProductFAQ.php:146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/REST/WooProductFAQ.php
+++ b/includes/REST/WooProductFAQ.php
@@ -146 +146 @@
+// FIX: use an allowlist; validate_file($args['post__in']) and restrict to a known base dir
 $args['post__in']       = $include;
```

## Cross-verified false positives

### ⚫ SSRF — `includes/REST/Settings.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/REST/Settings.php
+++ b/includes/REST/Settings.php
@@ -230 +230 @@
+// FIX: wp_http_validate_url( $initial_response ) + host allowlist before the request
 $initial_response = wp_remote_get( $api_endpoint, array( 'headers' => $headers ) );
```

### ⚫ XSS — `views/admin/taxonomy/edit.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/taxonomy/edit.php
+++ b/views/admin/taxonomy/edit.php
@@ -17 +17 @@
+            // FIX: esc_html( $_GET["tag_ID"] )   /* or esc_attr / wp_kses_post depending on context */
             value="<?php echo esc_attr( $_GET["tag_ID"] ); // phpcs:ignore ?>"
```

---

```
======================================
Round Summary

Target:          betterdocs
Version:         4.7.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      'topics'         => $scope['include'],
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
