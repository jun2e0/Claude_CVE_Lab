# Vulnerability Scan Report — `openpay-spei` v1.10.2

- Generated: 2026-08-18 02:30:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f966737a6a10d75d0fd3bfb981592df26ca9a30fc36572922fa1697fe4423a75`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `openpay_spei_gateway.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/openpay_spei_gateway.php
+++ b/openpay_spei_gateway.php
@@ -89 +89 @@
+        // FIX: use an allowlist; validate_file($obj) and restrict to a known base dir
         $obj = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          openpay-spei
Version:         1.10.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
