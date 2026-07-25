# Vulnerability Scan Report — `cdekdelivery` v5.0.1

- Generated: 2026-07-25 06:25:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eb4f2360203598e5f4c543fa15fe9b1564cfca9c1c429ba4a04d0b9196dae56c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ LFI — `src/Controllers/IntakeController.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/IntakeController.php
+++ b/src/Controllers/IntakeController.php
@@ -49 +49 @@
+                // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
                 $body = json_decode(file_get_contents('php://input'), true, 512, JSON_THROW_ON_ERROR);
```

### ⚫ LFI — `src/Controllers/OrderController.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/OrderController.php
+++ b/src/Controllers/OrderController.php
@@ -74 +74 @@
+                // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
                 $body = json_decode(file_get_contents('php://input'), true, 512, JSON_THROW_ON_ERROR);
```

### ⚫ LFI — `src/Controllers/OrderItemController.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/OrderItemController.php
+++ b/src/Controllers/OrderItemController.php
@@ -39 +39 @@
+                // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
                 $body = json_decode(file_get_contents('php://input'), true, 512, JSON_THROW_ON_ERROR);
```

---

```
======================================
Round Summary

Target:          cdekdelivery
Version:         5.0.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
