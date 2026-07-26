# Vulnerability Scan Report — `woo-asaas` v2.7.7

- Generated: 2026-07-26 15:03:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4f89ebe191f7a10eed65b009852593abde470e4f7ab9a6d39ca26810da848a2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `includes/webhook/class-endpoint.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/webhook/class-endpoint.php
+++ b/includes/webhook/class-endpoint.php
@@ -142 +142 @@
+				// FIX: use an allowlist; validate_file($raw_data) and restrict to a known base dir
 				$raw_data = file_get_contents( 'php://input' ); // @codingStandardsIgnoreLine WordPress.WP.AlternativeFunctions.file_get_contents wp_remote_get not work with php://input
```

---

```
======================================
Round Summary

Target:          woo-asaas
Version:         2.7.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
