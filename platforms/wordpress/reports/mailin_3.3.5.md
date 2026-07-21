# Vulnerability Scan Report — `mailin` v3.3.5

- Generated: 2026-07-17 08:39:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c085f55b93760803f75b6ed394b17ddf2b3ec36b9403b0ba70319a5e282b390`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `sendinblue.php:995` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sendinblue.php
+++ b/sendinblue.php
@@ -995 +995 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_retrieve_body(wp_remote_request(sprintf(self::RECAPTCHA_API_TEMPLATE,  http_build_query($data)), $args));
```

### 🟡 SSRF — `sendinblue.php:1037` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sendinblue.php
+++ b/sendinblue.php
@@ -1037 +1037 @@
+// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 $verify = wp_remote_post(self::TURNSTILE_SITE_VERIFY, $headers);
```

## Cross-verified false positives

### ⚫ XSS — `page/page-form.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/page/page-form.php
+++ b/page/page-form.php
@@ -236 +236 @@
+							// FIX: esc_html( $_GET['pid'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="pid" value="<?php echo esc_attr( $_GET['pid'] ); ?>">
```

---

```
======================================
Round Summary

Target:          mailin
Version:         3.3.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $data = wp_remote_retrieve_body(wp_remote_request(sprintf(self::RECAPTCHA_API_TE
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
