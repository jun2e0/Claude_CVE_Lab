# Vulnerability Scan Report — `login-customizer` v2.5.4

- Generated: 2026-07-24 13:26:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `35bf2f8a16a04474c42ca1a471b1b5a2bd4822004692e8a94677f3cb80a624e2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `src/Includes/Notification.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Includes/Notification.php
+++ b/src/Includes/Notification.php
@@ -136 +136 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

### 🟢 XSS — `src/Includes/Notification.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Includes/Notification.php
+++ b/src/Includes/Notification.php
@@ -142 +142 @@
+// FIX: esc_html( $later_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $later_url ?>">
```

### 🟢 XSS — `src/Includes/Notification.php:148` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Includes/Notification.php
+++ b/src/Includes/Notification.php
@@ -148 +148 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25324 +25324 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `src/Customizer/template-login-customizer.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Customizer/template-login-customizer.php
+++ b/src/Customizer/template-login-customizer.php
@@ -181 +181 @@
+								// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" name="redirect_to" value="<?php echo esc_url_raw( $_GET['redirect_to'] ); ?>" />
```

### ⚫ XSS — `src/Customizer/template-login-customizer.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Customizer/template-login-customizer.php
+++ b/src/Customizer/template-login-customizer.php
@@ -185 +185 @@
+								// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" name="action" value="<?php echo esc_attr( $_GET['action'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          login-customizer
Version:         2.5.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      <a href="<?php echo $dismiss_url ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
