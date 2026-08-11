# Vulnerability Scan Report — `kargo-takip-turkiye` v0.2.4

- Generated: 2026-08-11 08:34:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1fb2d3d581c153023960ec9587762300d0700e63244bd2cfb3e2ad965e4a2b69`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `kargo-takip-bulk-import.php:117` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/kargo-takip-bulk-import.php
+++ b/kargo-takip-bulk-import.php
@@ -117 +117 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     $handle = fopen($file, "r");
```

### 🔶 AUTH_BYPASS — `kargo-takip-turkiye.php:761` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from REQUEST in kargoTR_tracking_save_general_details - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          kargo-takip-turkiye
Version:         0.2.4
Finding:         lfi via fopen
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $handle = fopen($file, "r");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
