# Vulnerability Scan Report — `latest-post-shortcode` v14.2.3

- Generated: 2026-07-28 11:21:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2dd211ec41d9b3cf7d076d5d61cb2f7c63775fd9d129e89cdd557b995a950d94`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lps-block/block-preview.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $content/$position/$post_id); second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/lps-block/block-preview.php
+++ b/lps-block/block-preview.php
@@ -62 +62 @@
+	// FIX: esc_html( $hash )   /* or esc_attr / wp_kses_post depending on context */
 	$hash = md5( print_r( $content, true ) ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          latest-post-shortcode
Version:         14.2.3
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $hash = md5( print_r( $content, true ) ); // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
