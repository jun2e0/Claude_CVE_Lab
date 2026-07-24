# Vulnerability Scan Report — `furgonetka` v1.9.7

- Generated: 2026-07-24 00:21:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b5b71e092568b1242cc37535f9d9e52c15361d5158ad09049a1275769f0b6f0a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ LFI — `includes/api/class-furgonetka-cart.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/api/class-furgonetka-cart.php
+++ b/includes/api/class-furgonetka-cart.php
@@ -410 +410 @@
+        // FIX: use an allowlist; validate_file($_POST) and restrict to a known base dir
         $_POST      = array_merge( $_POST, json_decode( file_get_contents( 'php://input' ), true ) );
```

### ⚫ LFI — `includes/api/class-furgonetka-cart.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/api/class-furgonetka-cart.php
+++ b/includes/api/class-furgonetka-cart.php
@@ -529 +529 @@
+        // FIX: use an allowlist; validate_file($_POST) and restrict to a known base dir
         $_POST  = array_merge( $_POST, json_decode( file_get_contents( 'php://input' ), true ) );
```

### ⚫ LFI — `includes/trait/trait-furgonetka-store-api-request.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/trait/trait-furgonetka-store-api-request.php
+++ b/includes/trait/trait-furgonetka-store-api-request.php
@@ -16 +16 @@
+        // FIX: use an allowlist; validate_file($_POST) and restrict to a known base dir
         $_POST = array_merge( $_POST, json_decode( file_get_contents( 'php://input' ), true ) ?? [] );
```

---

```
======================================
Round Summary

Target:          furgonetka
Version:         1.9.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
