# Vulnerability Scan Report — `airwallex-online-payments-gateway` v1.34.0

- Generated: 2026-07-27 05:20:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6297d6cc5bd508a80cd8c24ac246e5ab1171794b79bdeed8451d8db05f6cc0af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `includes/Controllers/AirwallexController.php:383` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Controllers/AirwallexController.php
+++ b/includes/Controllers/AirwallexController.php
@@ -383 +383 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/Controllers/ConnectionFlowController.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Controllers/ConnectionFlowController.php
+++ b/includes/Controllers/ConnectionFlowController.php
@@ -126 +126 @@
+            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
             $content = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          airwallex-online-payments-gateway
Version:         1.34.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
