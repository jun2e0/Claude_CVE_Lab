# Vulnerability Scan Report — `health-check` v1.7.1

- Generated: 2026-07-29 14:17:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2291b36a03cdf2ade14797f75169c1931bc07eb6fc0f2cd629833fdd6e1b0607`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `HealthCheck/class-health-check-screenshots.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/HealthCheck/class-health-check-screenshots.php
+++ b/HealthCheck/class-health-check-screenshots.php
@@ -115 +115 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo base64_decode( $data );
```

### 🔵 LFI — `HealthCheck/Tools/class-health-check-files-integrity.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/HealthCheck/Tools/class-health-check-files-integrity.php
+++ b/HealthCheck/Tools/class-health-check-files-integrity.php
@@ -254 +254 @@
+		// FIX: use an allowlist; validate_file($local_file_body) and restrict to a known base dir
 		$local_file_body  = file_get_contents( $filepath . $file, FILE_USE_INCLUDE_PATH );
```

## Cross-verified false positives

### ⚫ SSRF — `HealthCheck/Tools/class-health-check-files-integrity.php:255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/HealthCheck/Tools/class-health-check-files-integrity.php
+++ b/HealthCheck/Tools/class-health-check-files-integrity.php
@@ -255 +255 @@
+		// FIX: wp_http_validate_url( $remote_file ) + host allowlist before the request
 		$remote_file      = wp_remote_get( 'https://core.svn.wordpress.org/tags/' . $wpversion . '/' . $file );
```

---

```
======================================
Round Summary

Target:          health-check
Version:         1.7.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo base64_decode( $data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
