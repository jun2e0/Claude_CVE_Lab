# Vulnerability Scan Report — `real-cookie-banner` v5.2.28

- Generated: 2026-07-17 08:44:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c88ad03c8c1c5f0f2e2e332076ef92839de6a1c393fc6d082e87bf25dfa9bc89`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ SSRF — `inc/rest/Scanner.php:233` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/rest/Scanner.php
+++ b/inc/rest/Scanner.php
@@ -233 +233 @@
+            // FIX: wp_http_validate_url( $result ) + host allowlist before the request
             $result = \wp_remote_get($url, ['redirection' => 0, 'cookies' => $requestArguments['cookies'], 'headers' => $requestArguments['headers'], 'timeout' => $requestArguments['timeout'], 'sslverify' => $requestArguments['sslverify']]);
```

---

```
======================================
Round Summary

Target:          real-cookie-banner
Version:         5.2.28
Finding:         ssrf via wp_remote
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $result = \wp_remote_get($url, ['redirection' => 0, 'cookies' => $requestArgumen
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
