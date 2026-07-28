# Vulnerability Scan Report — `pagarme-payments-for-woocommerce` v3.9.0

- Generated: 2026-07-28 04:18:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2718c316d15b36b97698959487b6987564360e9c38d0420a6ecf188635a2938c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `src/Controller/Webhooks.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Controller/Webhooks.php
+++ b/src/Controller/Webhooks.php
@@ -39 +39 @@
+        // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
         $payload = file_get_contents('php://input');
```

### ⚫ LFI — `src/Helper/Utils.php:434` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Helper/Utils.php
+++ b/src/Helper/Utils.php
@@ -434 +434 @@
+        // FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
         $post_data = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          pagarme-payments-for-woocommerce
Version:         3.9.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
