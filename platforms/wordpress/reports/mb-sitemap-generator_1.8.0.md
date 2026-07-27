# Vulnerability Scan Report — `mb-sitemap-generator` v1.8.0

- Generated: 2026-07-27 05:39:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2aebfade85e19f6c11942cc4e98353935fc9b1a5124aeb5d9b45c637b7c6499b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ SSRF — `sitemapgenerator.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches curl_setopt_url with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches curl_setopt_url

**Suggested fix (diff):**

```diff
--- a/sitemapgenerator.php
+++ b/sitemapgenerator.php
@@ -155 +155 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_setopt($ch, CURLOPT_URL, $requestURL);
```

### ⚫ SSRF — `trunk/sitemapgenerator.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches curl_setopt_url with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches curl_setopt_url

**Suggested fix (diff):**

```diff
--- a/trunk/sitemapgenerator.php
+++ b/trunk/sitemapgenerator.php
@@ -155 +155 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_setopt($ch, CURLOPT_URL, $requestURL);
```

---

```
======================================
Round Summary

Target:          mb-sitemap-generator
Version:         1.8.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
