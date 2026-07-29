# Vulnerability Scan Report — `wc-multishipping` v3.0.6

- Generated: 2026-07-29 04:35:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7f3cbc1a8c7c8f60c9df92c84ea884ff873f037370808d81cf485bc265f1e3f5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/admin/partials/orders/abstract_classes/wms_orders_list_table.php:202` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/partials/orders/abstract_classes/wms_orders_list_table.php
+++ b/inc/admin/partials/orders/abstract_classes/wms_orders_list_table.php
@@ -202 +202 @@
+					// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="page" value="<?php echo wms_display_value( wp_unslash( $_REQUEST['page'] ) ); ?>" />
```

### 🟡 SSRF — `inc/admin/classes/deactivation/wms_deactivation_feedback.php:103` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/classes/deactivation/wms_deactivation_feedback.php
+++ b/inc/admin/classes/deactivation/wms_deactivation_feedback.php
@@ -103 +103 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

---

```
======================================
Round Summary

Target:          wc-multishipping
Version:         3.0.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <input type="hidden" name="page" value="<?php echo wms_display_value( wp_unslash
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
