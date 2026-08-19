# Vulnerability Scan Report — `facebook-conversion-pixel` v3.4.0

- Generated: 2026-08-19 10:17:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20eaa46c25bc045c1137bee521ae11703cb979fbb219bdf2888a891f96e09359`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ SSRF — `includes/api.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/api.php
+++ b/includes/api.php
@@ -156 +156 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_request( $url, array(
```

### ⚫ SSRF — `includes/api.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/api.php
+++ b/includes/api.php
@@ -232 +232 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_request( $url, array(
```

### ⚫ SSRF — `includes/notices/notices.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/notices/notices.php
+++ b/includes/notices/notices.php
@@ -174 +174 @@
+// FIX: wp_http_validate_url( $return ) + host allowlist before the request
 $return = wp_remote_post( $url, $args );
```

---

```
======================================
Round Summary

Target:          facebook-conversion-pixel
Version:         3.4.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
