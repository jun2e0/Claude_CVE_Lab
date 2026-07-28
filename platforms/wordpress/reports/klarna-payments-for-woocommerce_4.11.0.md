# Vulnerability Scan Report — `klarna-payments-for-woocommerce` v4.11.0

- Generated: 2026-07-28 04:43:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe35e1645b7eddf4ca97487a4d4c01ddad3678fe782ab210f75e3e7346cb683a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `classes/class-kp-callbacks.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class-kp-callbacks.php
+++ b/classes/class-kp-callbacks.php
@@ -31 +31 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( 'php://input' ), true );
```

---

```
======================================
Round Summary

Target:          klarna-payments-for-woocommerce
Version:         4.11.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
