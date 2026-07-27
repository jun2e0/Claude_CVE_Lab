# Vulnerability Scan Report — `accordion-slider` v1.9.15

- Generated: 2026-07-27 04:50:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `23cbaaaad79d54782182a843a9bdcb1df1ec69938673c05aac117adcf9987b9b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-accordion-slider-admin.php:614` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-accordion-slider-admin.php
+++ b/admin/class-accordion-slider-admin.php
@@ -614 +614 @@
+// FIX: esc_html( $accordion_output )   /* or esc_attr / wp_kses_post depending on context */
 echo $accordion_output;
```

### 🟠 XSS — `admin/class-accordion-slider-admin.php:965` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-accordion-slider-admin.php
+++ b/admin/class-accordion-slider-admin.php
@@ -965 +965 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->load_content_type_settings( $type, $panel_default_settings, $panel_settings );
```

### 🟡 SSRF — `admin/class-accordion-slider-add-ons.php:318` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-accordion-slider-add-ons.php
+++ b/admin/class-accordion-slider-add-ons.php
@@ -318 +318 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### ⚪ XSS — `admin/views/accordion/accordion.php:2` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/accordion/accordion.php
+++ b/admin/views/accordion/accordion.php
@@ -2 +2 @@
+	// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 	<h2><?php echo isset( $_GET['action'] ) && $_GET['action'] === 'edit' ? __( 'Edit Accordion', 'accordion-slider' ) : __( 'Add New Accordion', 'accordion-slider' ); ?></h2>
```

### ⚪ XSS — `admin/views/accordion/accordion.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/accordion/accordion.php
+++ b/admin/views/accordion/accordion.php
@@ -55 +55 @@
+						// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="submit" name="submit" class="button-primary" value="<?php echo isset( $_GET['action'] ) && $_GET['action'] === 'edit' ? __( 'Update', 'accordion-slider' ) : __( 'Create', 'accordion-slider' ); ?>" />
```

## Cross-verified false positives

### ⚫ XSS — `admin/class-accordion-slider-admin.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-accordion-slider-admin.php
+++ b/admin/class-accordion-slider-admin.php
@@ -445 +445 @@
+        // FIX: esc_html( $accordion )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode( $accordion );
```

---

```
======================================
Round Summary

Target:          accordion-slider
Version:         1.9.15
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo $accordion_output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
