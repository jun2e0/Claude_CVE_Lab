# Vulnerability Scan Report — `popup-maker-wp` v1.4.5

- Generated: 2026-07-26 06:38:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6b071a0cd82324ad5a0bd2c2c75f511686b3b4aead24ddff35456a9aba1756fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `com/classes/SGPMPage.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/com/classes/SGPMPage.php
+++ b/com/classes/SGPMPage.php
@@ -128 +128 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = sanitize_text_field($_REQUEST['include']);
```

---

```
======================================
Round Summary

Target:          popup-maker-wp
Version:         1.4.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
