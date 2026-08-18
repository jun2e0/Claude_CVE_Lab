# Vulnerability Scan Report — `woocommerce-extra-fee-option` v1.1.2

- Generated: 2026-08-18 05:23:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5e1346609f923daf15efe389a61b5d96cd286436549fb868a2d1766409bf4183`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `wc-extra-fee-option.php:217` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wc-extra-fee-option.php
+++ b/wc-extra-fee-option.php
@@ -217 +217 @@
+				// FIX: esc_html( $actionurl )   /* or esc_attr / wp_kses_post depending on context */
 				<form action="<?php echo $actionurl; ?>" method="post">
```

---

```
======================================
Round Summary

Target:          woocommerce-extra-fee-option
Version:         1.1.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <form action="<?php echo $actionurl; ?>" method="post">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
