# Vulnerability Scan Report — `woo-xendit-virtual-accounts` v7.1.0

- Generated: 2026-07-25 14:04:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `69f8b3d45f64dc24e2e6eb6027945dc632850757f0531caf39245676718d30b2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ LFI — `woocommerce-xendit-pg.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/woocommerce-xendit-pg.php
+++ b/woocommerce-xendit-pg.php
@@ -256 +256 @@
+            // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
             $data = file_get_contents('php://input');
```

### ⚫ LFI — `woocommerce-xendit-pg.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/woocommerce-xendit-pg.php
+++ b/woocommerce-xendit-pg.php
@@ -381 +381 @@
+                // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                 $data = file_get_contents("php://input");
```

### ⚫ LFI — `woocommerce-xendit-pg.php:470` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/woocommerce-xendit-pg.php
+++ b/woocommerce-xendit-pg.php
@@ -470 +470 @@
+            // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
             $data = file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          woo-xendit-virtual-accounts
Version:         7.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
