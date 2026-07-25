# Vulnerability Scan Report — `wp-fundraising-donation` v1.7.9

- Generated: 2026-07-25 02:24:16Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `7c67dc340f9e482731530447de255d0baa0c7d999bae6422273999af5aeb9fdf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `apps/payment/application/paypal/ipn.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/apps/payment/application/paypal/ipn.php
+++ b/apps/payment/application/paypal/ipn.php
@@ -40 +40 @@
+		// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 		$raw_post_data  = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          wp-fundraising-donation
Version:         1.7.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
