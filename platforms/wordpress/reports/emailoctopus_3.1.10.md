# Vulnerability Scan Report — `emailoctopus` v3.1.10

- Generated: 2026-07-27 04:31:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `78dbd024a3f59497a6804ee6e519a97461cf01dd19eed6543e10a99ed858c0b2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ SSRF — `src/Deprecated.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Deprecated.php
+++ b/src/Deprecated.php
@@ -378 +378 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api, ['body' => $body]);
```

### ⚫ XSS — `src/Deprecated.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Deprecated.php
+++ b/src/Deprecated.php
@@ -216 +216 @@
+            // FIX: esc_html( $form_data['title'] )   /* or esc_attr / wp_kses_post depending on context */
             printf('<h2 class="emailoctopus-heading">%s</h2>', wp_kses_post($form_data['title']));
```

### ⚫ XSS — `src/Deprecated.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Deprecated.php
+++ b/src/Deprecated.php
@@ -220 +220 @@
+            // FIX: esc_html( $form_data['description'] )   /* or esc_attr / wp_kses_post depending on context */
             printf('<p>%s</p>', wp_kses_post($form_data['description']));
```

---

```
======================================
Round Summary

Target:          emailoctopus
Version:         3.1.10
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
