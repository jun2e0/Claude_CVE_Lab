# Vulnerability Scan Report — `fluent-community` v2.7.0

- Generated: 2026-07-21 15:35:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2eda270a7e300c4489f13720d3dc54d45708e49a4f754f51d7fdcd37d5edf569`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `Modules/Auth/AuthModdule.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/Modules/Auth/AuthModdule.php
+++ b/Modules/Auth/AuthModdule.php
@@ -67 +67 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect($url, 302); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
```

### ⚫ XSS — `Modules/Auth/AuthModdule.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Modules/Auth/AuthModdule.php
+++ b/Modules/Auth/AuthModdule.php
@@ -256 +256 @@
+                            // FIX: esc_html( $currentUrl )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo do_shortcode('[fluent_auth_reset_password redirect_to="' . esc_url($currentUrl) . '"]'); ?>
```

### ⚫ XSS — `Modules/Auth/AuthModdule.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Modules/Auth/AuthModdule.php
+++ b/Modules/Auth/AuthModdule.php
@@ -259 +259 @@
+                                    // FIX: esc_html( $currentUrl )   /* or esc_attr / wp_kses_post depending on context */
                                     <a href="<?php echo esc_url(add_query_arg('form', 'login', $currentUrl)); ?>">
```

### ⚫ XSS — `Modules/Auth/AuthModdule.php:718` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Modules/Auth/AuthModdule.php
+++ b/Modules/Auth/AuthModdule.php
@@ -718 +718 @@
+                // FIX: esc_html( $reditectUrl )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="fcom_redirect" value="<?php echo esc_url($reditectUrl); ?>"/>
```

### ⚫ XSS — `Modules/Auth/AuthModdule.php:741` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Modules/Auth/AuthModdule.php
+++ b/Modules/Auth/AuthModdule.php
@@ -741 +741 @@
+                        // FIX: esc_html( $currentUrl )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo do_shortcode('[fluent_auth_login redirect_to="' . esc_url($currentUrl) . '"]'); ?>
```

### ⚫ XSS — `Modules/Auth/AuthModdule.php:752` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Modules/Auth/AuthModdule.php
+++ b/Modules/Auth/AuthModdule.php
@@ -752 +752 @@
+                                // FIX: esc_html( $currentUrl )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="<?php echo esc_url(AuthHelper::getLostPasswordUrl($currentUrl)); ?>">
```

---

```
======================================
Round Summary

Target:          fluent-community
Version:         2.7.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
