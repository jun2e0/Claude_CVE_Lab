# Vulnerability Scan Report — `woo-custom-product-addons` v3.1.5

- Generated: 2026-07-24 08:26:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `131790402f8f9d97773a94f63d6240c71965bf23210918864c7015c4c574a701`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `includes/backend/admin.php:342` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $post_id)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/backend/admin.php
+++ b/includes/backend/admin.php
@@ -342 +342 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect($url);
```

---

```
======================================
Round Summary

Target:          woo-custom-product-addons
Version:         3.1.5
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect($url);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
