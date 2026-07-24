# Vulnerability Scan Report — `wd-instagram-feed` v1.4.35

- Generated: 2026-07-24 04:46:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a3e4d4f511f77be0f1015039c8bbe3d940cc127fb9283016cf6de259f9b1ae8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `wd/includes/api.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/wd/includes/api.php
+++ b/wd/includes/api.php
@@ -61 +61 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_get("https://api.web-dorado.com/hash/" . sanitize_text_field($_SERVER['REMOTE_ADDR']) . "/" . sanitize_text_field($_SERVER['HTTP_HOST']));
```

---

```
======================================
Round Summary

Target:          wd-instagram-feed
Version:         1.4.35
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
