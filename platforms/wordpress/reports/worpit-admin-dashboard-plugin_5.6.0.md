# Vulnerability Scan Report — `worpit-admin-dashboard-plugin` v5.6.0

- Generated: 2026-07-27 02:47:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fbd1e1d8be5a6c164fd8f35b675d920e0370fbc09055425d9de7f3f1db52abe1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `lib/src/Handlers/Request.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/src/Handlers/Request.php
+++ b/lib/src/Handlers/Request.php
@@ -31 +31 @@
+		// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 		return $this->input ??= (string)\file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          worpit-admin-dashboard-plugin
Version:         5.6.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
