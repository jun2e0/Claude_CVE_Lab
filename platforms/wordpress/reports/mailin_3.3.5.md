# Vulnerability Scan Report — `mailin` v3.3.5

- Generated: 2026-07-31 05:54:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c085f55b93760803f75b6ed394b17ddf2b3ec36b9403b0ba70319a5e282b390`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `inc/push-api.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/push-api.php
+++ b/inc/push-api.php
@@ -173 +173 @@
+// FIX: strip CR/LF and sanitize before header( $responseHeaders['content-type'] )
 header('Content-Type: ' . $responseHeaders['content-type']);
```

## Cross-verified false positives

### ⚫ SSRF — `sendinblue.php:995` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sendinblue.php
+++ b/sendinblue.php
@@ -995 +995 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_retrieve_body(wp_remote_request(sprintf(self::RECAPTCHA_API_TEMPLATE,  http_build_query($data)), $args));
```

### ⚫ SSRF — `sendinblue.php:1037` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sendinblue.php
+++ b/sendinblue.php
@@ -1037 +1037 @@
+// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 $verify = wp_remote_post(self::TURNSTILE_SITE_VERIFY, $headers);
```

### ⚫ XSS — `page/page-form.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      header('Content-Type: ' . $responseHeaders['content-type']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
