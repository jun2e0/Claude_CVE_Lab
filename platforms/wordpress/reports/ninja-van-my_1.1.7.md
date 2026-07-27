# Vulnerability Scan Report — `ninja-van-my` v1.1.7

- Generated: 2026-07-27 00:24:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `21faa47ff82098fa1354ac2a41542fab37d446bc858ce288623d881c53927bb1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `includes/Worker/Callback.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Worker/Callback.php
+++ b/includes/Worker/Callback.php
@@ -179 +179 @@
+                            // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
                             $request = json_decode(file_get_contents('php://input'));
```

---

```
======================================
Round Summary

Target:          ninja-van-my
Version:         1.1.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
