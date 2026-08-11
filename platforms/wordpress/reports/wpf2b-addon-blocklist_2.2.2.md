# Vulnerability Scan Report — `wpf2b-addon-blocklist` v2.2.2

- Generated: 2026-08-11 07:51:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5a29e5248cc2fb0b1347bd0ce0e5a2670f26034a04952b81bff0defc8c8877b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `classes/RestPermission.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/RestPermission.php
+++ b/classes/RestPermission.php
@@ -242 +242 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         if (!is_null($body = file_get_contents('php://input'))) {
```

---

```
======================================
Round Summary

Target:          wpf2b-addon-blocklist
Version:         2.2.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
