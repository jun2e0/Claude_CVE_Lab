# Vulnerability Scan Report — `popup-by-supsystic` v1.11.1

- Generated: 2026-07-27 11:27:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `092117fb56fce72a16afd9b58ed6a7e97772b3bfb8c164564b3b4e18b225f6aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `modules/subscribe/classes/Webhook.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/subscribe/classes/Webhook.php
+++ b/modules/subscribe/classes/Webhook.php
@@ -41 +41 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          popup-by-supsystic
Version:         1.11.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
