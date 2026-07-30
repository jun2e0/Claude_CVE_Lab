# Vulnerability Scan Report — `blogvault-real-time-backup` v6.62

- Generated: 2026-07-30 11:57:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b6ef30c83cf994b6b6ac10309d017891195961ea3bd32c97a3c652a74f5904fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `protect/request.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/protect/request.php
+++ b/protect/request.php
@@ -462 +462 @@
+		// FIX: use an allowlist; validate_file($_raw_body) and restrict to a known base dir
 		$_raw_body = file_get_contents("php://input", false, null, 0, $read_limit + 1);
```

---

```
======================================
Round Summary

Target:          blogvault-real-time-backup
Version:         6.62
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
