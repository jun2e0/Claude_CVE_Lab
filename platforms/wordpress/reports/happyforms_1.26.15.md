# Vulnerability Scan Report — `happyforms` v1.26.15

- Generated: 2026-07-24 06:43:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `95350c984a9bf3c489df8c2d19092a90f6e96233e882274ca3775740cfb252c4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `core/classes/class-wp-customize-form-manager.php:212` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/classes/class-wp-customize-form-manager.php
+++ b/core/classes/class-wp-customize-form-manager.php
@@ -212 +212 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo($template);
```

### 🟢 XSS — `core/classes/class-wp-customize-form-manager.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/classes/class-wp-customize-form-manager.php
+++ b/core/classes/class-wp-customize-form-manager.php
@@ -242 +242 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo($template);
```

### 🟢 XSS — `core/classes/class-wp-customize-form-manager.php:373` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/classes/class-wp-customize-form-manager.php
+++ b/core/classes/class-wp-customize-form-manager.php
@@ -373 +373 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo ($template);
```

### 🟢 XSS — `core/classes/class-wp-customize-form-manager.php:399` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/classes/class-wp-customize-form-manager.php
+++ b/core/classes/class-wp-customize-form-manager.php
@@ -399 +399 @@
+// FIX: esc_html( $additional_css )   /* or esc_attr / wp_kses_post depending on context */
 echo ($additional_css);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `happyforms.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/happyforms.php
+++ b/happyforms.php
@@ -18 +18 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 	wp_redirect( $_SERVER['REQUEST_URI'] );
```

### ⚫ XSS — `core/classes/class-admin-notices.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/classes/class-admin-notices.php
+++ b/core/classes/class-admin-notices.php
@@ -184 +184 @@
+			// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="happyforms-notice-<?php echo esc_attr( $id ); ?>" class="<?php echo esc_attr( $classes_string ); ?>"<?php echo $nonce; ?>>
```

---

```
======================================
Round Summary

Target:          happyforms
Version:         1.26.15
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      echo($template);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
