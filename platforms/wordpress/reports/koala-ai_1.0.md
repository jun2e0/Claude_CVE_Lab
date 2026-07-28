# Vulnerability Scan Report — `koala-ai` v1.0

- Generated: 2026-07-28 08:25:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1fe3ad6356d9f96f19a5cc3fd7f7dd1bc7368c49446ef908e9ad659380bb1dea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `KoalaAI-API.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/KoalaAI-API.php
+++ b/KoalaAI-API.php
@@ -105 +105 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $method ) + allowlist
 call_user_func(array(__CLASS__, $method), $data);
```

## Cross-verified false positives

### ⚫ LFI — `KoalaAI-API.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/KoalaAI-API.php
+++ b/KoalaAI-API.php
@@ -74 +74 @@
+			// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 			$json    = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          koala-ai
Version:         1.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      call_user_func(array(__CLASS__, $method), $data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
