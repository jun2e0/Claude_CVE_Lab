# Vulnerability Scan Report — `official-easymailing` v1.5.0

- Generated: 2026-07-29 23:19:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `61433c98540a6e354da1954b19684c52627e0a66ad3e43986995cb4fa4591b38`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `src/Core/Http/Request.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/Core/Http/Request.php
+++ b/src/Core/Http/Request.php
@@ -90 +90 @@
+			// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 			return fopen('php://input', 'r');
```

### ⚫ LFI — `src/Core/Http/Request.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Core/Http/Request.php
+++ b/src/Core/Http/Request.php
@@ -100 +100 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->content = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          official-easymailing
Version:         1.5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
