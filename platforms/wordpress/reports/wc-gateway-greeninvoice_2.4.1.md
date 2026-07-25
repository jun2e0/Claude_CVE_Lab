# Vulnerability Scan Report — `wc-gateway-greeninvoice` v2.4.1

- Generated: 2026-07-25 02:40:50Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `23c0243a223016e8a5be0eb88feac56f35bb1267b10b56fd1a61025494e54805`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `includes/utilities/class-ipn-handler.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/utilities/class-ipn-handler.php
+++ b/includes/utilities/class-ipn-handler.php
@@ -161 +161 @@
+		// FIX: use an allowlist; validate_file($ipn_data) and restrict to a known base dir
 		parse_str( file_get_contents( 'php://input' ), $ipn_data );
```

---

```
======================================
Round Summary

Target:          wc-gateway-greeninvoice
Version:         2.4.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
