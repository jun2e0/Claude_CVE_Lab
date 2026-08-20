# Vulnerability Scan Report — `skydropx` v1.1.3

- Generated: 2026-08-20 23:55:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7722bc8f99dc5e02c850a20c384abc126a529b19ea254cb94b2aed4f8f1b519d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `includes/class-skydropx-legacy-controllers.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-skydropx-legacy-controllers.php
+++ b/includes/class-skydropx-legacy-controllers.php
@@ -40 +40 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = (is_null($data) || empty($data)) ? file_get_contents('php://input') : $data;
```

### ⚫ LFI — `includes/class-skydropx-legacy-controllers.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-skydropx-legacy-controllers.php
+++ b/includes/class-skydropx-legacy-controllers.php
@@ -92 +92 @@
+            // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
             $json = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          skydropx
Version:         1.1.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
