# Vulnerability Scan Report — `wompi-portal-de-pagos` v3.2.0

- Generated: 2026-08-10 11:28:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c98eacb4bc31fc6852c9de952f06c2c3eb1b980294714512508d947f8f7688aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `includes/class-wompi-portal-pagos-webhook-handler.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wompi-portal-pagos-webhook-handler.php
+++ b/includes/class-wompi-portal-pagos-webhook-handler.php
@@ -28 +28 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		$input = sanitize_text_field(wp_unslash(file_get_contents('php://input')));
```

---

```
======================================
Round Summary

Target:          wompi-portal-de-pagos
Version:         3.2.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
