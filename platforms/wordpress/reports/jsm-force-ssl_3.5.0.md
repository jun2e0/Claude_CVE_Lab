# Vulnerability Scan Report — `jsm-force-ssl` v3.5.0

- Generated: 2026-07-23 13:36:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b40f8f94b45eb69075483098abf891897bbfdead80990e519502755eb3d4468`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `jsm-force-ssl.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/jsm-force-ssl.php
+++ b/jsm-force-ssl.php
@@ -136 +136 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER[ 'HTTP_HOST' ], home_url() ) )
 					wp_redirect( 'https://' . $_SERVER[ 'HTTP_HOST' ] . $_SERVER[ 'REQUEST_URI' ], 301 );
```

---

```
======================================
Round Summary

Target:          jsm-force-ssl
Version:         3.5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
