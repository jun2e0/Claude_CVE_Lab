# Vulnerability Scan Report — `woo-discount-rules` v2.6.16

- Generated: 2026-07-27 07:14:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `308bc60b9ed3116a26a2673ed80a51efa5a382c3d7757be6f109f4bbb4d45a2e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `v2/App/Helpers/Input.php:763` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/v2/App/Helpers/Input.php
+++ b/v2/App/Helpers/Input.php
@@ -763 +763 @@
+            // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
             isset($this->_raw_input_stream) OR $this->_raw_input_stream = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          woo-discount-rules
Version:         2.6.16
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
