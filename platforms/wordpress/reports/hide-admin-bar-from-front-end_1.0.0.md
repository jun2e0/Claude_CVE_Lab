# Vulnerability Scan Report — `hide-admin-bar-from-front-end` v1.0.0

- Generated: 2026-08-10 05:16:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `788ee5a1dedf5f47c5853ccde6cd495f944861b18fdf9b7e7421492f506b54d8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `hide-admin-bar-from-front-end.php:25` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/hide-admin-bar-from-front-end.php
+++ b/hide-admin-bar-from-front-end.php
@@ -25 +25 @@
+   // FIX: use an allowlist; validate_file($itm) and restrict to a known base dir
    include($itm);
```

---

```
======================================
Round Summary

Target:          hide-admin-bar-from-front-end
Version:         1.0.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      include($itm);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
