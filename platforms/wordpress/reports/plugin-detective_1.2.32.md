# Vulnerability Scan Report — `plugin-detective` v1.2.32

- Generated: 2026-07-27 10:15:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20a4c3a48bb569d8b4242ca3456e12cde25d1f1a4431e0f519f189647df50dd1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `troubleshoot/includes/class-api.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/troubleshoot/includes/class-api.php
+++ b/troubleshoot/includes/class-api.php
@@ -123 +123 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		$json = file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          plugin-detective
Version:         1.2.32
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
