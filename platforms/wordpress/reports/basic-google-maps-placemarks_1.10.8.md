# Vulnerability Scan Report — `basic-google-maps-placemarks` v1.10.8

- Generated: 2026-07-30 01:13:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b5b71489f0068f74997ad03270661dabdce75bf36b457f6c29ad30a363c9291e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `core.php:986` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core.php
+++ b/core.php
@@ -986 +986 @@
+					// FIX: esc_html( $coordinates )   /* or esc_attr / wp_kses_post depending on context */
 					__( "Geocode response:", 'basic-google-maps-placemarks' ) . ' <pre>' . print_r( $coordinates, true ) . '</pre>',
```

---

```
======================================
Round Summary

Target:          basic-google-maps-placemarks
Version:         1.10.8
Finding:         xss via print_r
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      __( "Geocode response:", 'basic-google-maps-placemarks' ) . ' <pre>' . print_r( 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
