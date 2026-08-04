# Vulnerability Scan Report — `xps-ship-integration` v2.0.12

- Generated: 2026-08-04 06:29:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ee03417732d46e9c1ba112c60f4cb13729edc0173299c1f0935fe0f64fb8e4f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `xpsship-integration.php:830` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/xpsship-integration.php
+++ b/xpsship-integration.php
@@ -830 +830 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          xps-ship-integration
Version:         2.0.12
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
