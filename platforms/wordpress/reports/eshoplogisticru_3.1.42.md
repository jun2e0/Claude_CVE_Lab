# Vulnerability Scan Report — `eshoplogisticru` v3.1.42

- Generated: 2026-09-16 05:56:55Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e25ed99f4d7ed9f4a4a4e82939c50a4d6b3b0414df1159a5a3389cd5c2a590fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ SSRF — `Http/Controllers/WidgetController.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Http/Controllers/WidgetController.php
+++ b/Http/Controllers/WidgetController.php
@@ -128 +128 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_post( $apiUrl . $method, $requestArgs );
```

### 🔶 BROKEN_ACCESS_CONTROL — `Modules/Ajax.php:570` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler updateShippingAddress is [PUBLIC | CRITICAL] with guard=wc-esl-shipping and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          eshoplogisticru
Version:         3.1.42
Finding:         ssrf via wp_remote
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post( $apiUrl . $method, $requestArgs );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
