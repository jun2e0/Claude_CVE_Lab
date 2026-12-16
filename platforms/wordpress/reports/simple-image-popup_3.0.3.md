# Vulnerability Scan Report — `simple-image-popup` v3.0.3

- Generated: 2026-12-16 22:32:37Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c760812a0cfb435b923a45c9c0a6ee0b79886228ef29da31ed96d410593d168f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/Admin/RestController.php:231` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Admin/RestController.php
+++ b/includes/Admin/RestController.php
@@ -231 +231 @@
+        // FIX: use an allowlist; validate_file($include_ids) and restrict to a known base dir
         $include_ids = $request->get_param('include');
```

---

```
======================================
Round Summary

Target:          simple-image-popup
Version:         3.0.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $include_ids = $request->get_param('include');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
