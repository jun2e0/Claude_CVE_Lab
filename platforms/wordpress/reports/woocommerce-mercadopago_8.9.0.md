# Vulnerability Scan Report — `woocommerce-mercadopago` v8.9.0

- Generated: 2026-07-30 01:11:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a21703ee762cab781bfeb937d2189db4f614ea8dad0e75f4afa93015a73bb172`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `src/Notification/CoreNotification.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Notification/CoreNotification.php
+++ b/src/Notification/CoreNotification.php
@@ -51 +51 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         return file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          woocommerce-mercadopago
Version:         8.9.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
