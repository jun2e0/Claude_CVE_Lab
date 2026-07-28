# Vulnerability Scan Report — `all-in-one-intranet` v1.9.1

- Generated: 2026-07-28 05:06:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c8f5768845476528d29f9ac92b8c867c65938e611b1707a91413adfe47d29756`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `core/core_all_in_one_intranet.php:1230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/core_all_in_one_intranet.php
+++ b/core/core_all_in_one_intranet.php
@@ -1230 +1230 @@
+							// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 							<strong><?php echo esc_html( htmlentities2( $this->get_error_string( $error_setting[ $i ] . '|' . $error_code[ $i ] ) ) ); ?></strong>
```

---

```
======================================
Round Summary

Target:          all-in-one-intranet
Version:         1.9.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
