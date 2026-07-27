# Vulnerability Scan Report — `dibs-easy-for-woocommerce` v2.14.6

- Generated: 2026-07-27 07:11:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3408e9f597b45b6a19a8eb2810da4a810ac861e989c02d6ebae6deab86b8dd18`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `classes/class-nets-easy-api-callbacks.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class-nets-easy-api-callbacks.php
+++ b/classes/class-nets-easy-api-callbacks.php
@@ -54 +54 @@
+			// FIX: use an allowlist; validate_file($post_body) and restrict to a known base dir
 			$post_body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          dibs-easy-for-woocommerce
Version:         2.14.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
