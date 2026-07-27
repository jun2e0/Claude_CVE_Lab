# Vulnerability Scan Report — `allaccessible` v2.1.5

- Generated: 2026-07-27 11:11:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4a1eb9dd2b278bb1e3e5f748da035b12cdfec7833fe27371c3e13e722d04b154`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ SSRF — `inc/DeactivationSurvey.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/DeactivationSurvey.php
+++ b/inc/DeactivationSurvey.php
@@ -314 +314 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post('https://app.allaccessible.org/api/wp-feedback', array(
```

### ⚫ XSS — `inc/ImageManagerPage.php:322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/ImageManagerPage.php
+++ b/inc/ImageManagerPage.php
@@ -322 +322 @@
+                        // FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
                         echo esc_html($text);
```

### ⚫ XSS — `inc/ImageManagerPage.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/ImageManagerPage.php
+++ b/inc/ImageManagerPage.php
@@ -343 +343 @@
+                            // FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
                             data-current-text="<?php echo esc_attr($text); ?>"
```

---

```
======================================
Round Summary

Target:          allaccessible
Version:         2.1.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
