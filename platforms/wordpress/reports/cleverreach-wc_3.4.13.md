# Vulnerability Scan Report — `cleverreach-wc` v3.4.13

- Generated: 2026-09-18 00:13:12Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `805cecb21a0dde008ac57306c3164f0c40d5887a8d59aefb1c44c464e9438b95`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `Components/Util/class-http-helper.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Components/Util/class-http-helper.php
+++ b/Components/Util/class-http-helper.php
@@ -52 +52 @@
+		// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 		$file_contents = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          cleverreach-wc
Version:         3.4.13
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
