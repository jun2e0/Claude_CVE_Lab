# Vulnerability Scan Report — `popup-box` v3.2.15

- Generated: 2026-08-03 07:45:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bbe519b43abc5dd489e50bdabc8bf5dc696effcab5a8830a66c459b0a910b282`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `classes/Admin/Settings.php:155` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Settings.php
+++ b/classes/Admin/Settings.php
@@ -155 +155 @@
+// FIX: json_decode($param) OR unserialize($param, ['allowed_classes' => false])
 $param           = maybe_unserialize( $result->param );
```

---

```
======================================
Round Summary

Target:          popup-box
Version:         3.2.15
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $param           = maybe_unserialize( $result->param );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
