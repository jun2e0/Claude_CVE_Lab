# Vulnerability Scan Report — `retainful-next-order-coupon-for-woocommerce` v2.6.44

- Generated: 2026-07-17 16:24:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fbc66d1c2decf96b9433d1518a6492822b63c554424efe9a18feb0ca0bd932b8`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ LFI — `src/helpers/Input.php:764` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/helpers/Input.php
+++ b/src/helpers/Input.php
@@ -764 +764 @@
+            // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
             isset($this->_raw_input_stream) or $this->_raw_input_stream = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          retainful-next-order-coupon-for-woocommerce
Version:         2.6.44
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      isset($this->_raw_input_stream) or $this->_raw_input_stream = file_get_contents(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
