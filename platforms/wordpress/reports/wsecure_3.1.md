# Vulnerability Scan Report — `wsecure` v3.1

- Generated: 2026-08-21 05:45:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0964175e9d6684e1552af0fe1477a5c3befd7057bbd737b9c9ea33e4334f7540`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `ipinfo.php:23` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ipinfo.php
+++ b/ipinfo.php
@@ -23 +23 @@
+// FIX: use an allowlist; validate_file($ipInfo) and restrict to a known base dir
 $ipInfo = json_decode(file_get_contents($ipURL), true);
```

---

```
======================================
Round Summary

Target:          wsecure
Version:         3.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $ipInfo = json_decode(file_get_contents($ipURL), true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
