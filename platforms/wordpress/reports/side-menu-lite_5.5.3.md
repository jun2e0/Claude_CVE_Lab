# Vulnerability Scan Report — `side-menu-lite` v5.5.3

- Generated: 2026-07-21 15:33:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe73a24233147aa0aa08fc07f3ffceea0c40552c982d5dc71139cbf1db77660e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `classes/Admin/Settings.php:165` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Settings.php
+++ b/classes/Admin/Settings.php
@@ -165 +165 @@
+// FIX: json_decode($param) OR unserialize($param, ['allowed_classes' => false])
 $param           = maybe_unserialize( $result->param );
```

---

```
======================================
Round Summary

Target:          side-menu-lite
Version:         5.5.3
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $param           = maybe_unserialize( $result->param );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
