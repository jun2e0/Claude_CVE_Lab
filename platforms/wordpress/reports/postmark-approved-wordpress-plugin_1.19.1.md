# Vulnerability Scan Report — `postmark-approved-wordpress-plugin` v1.19.1

- Generated: 2026-07-23 03:21:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d7920790d76e59a79c95e6e9ab2beba77a41c191022a90960c82d3873ec11729`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SQLI — `postmark.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/postmark.php
+++ b/postmark.php
@@ -170 +170 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table ORDER BY log_entry_date DESC LIMIT %d OFFSET %d", 10, $_POST['offset'] ) );
```

---

```
======================================
Round Summary

Target:          postmark-approved-wordpress-plugin
Version:         1.19.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
