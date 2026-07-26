# Vulnerability Scan Report — `paytm-payments` v2.8.8

- Generated: 2026-07-26 14:08:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f26e596cb17db811a849894aa964beaa9d959869e0257df3dc3701e2d9772b8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `woo-paytm.php:259` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $order_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/woo-paytm.php
+++ b/woo-paytm.php
@@ -259 +259 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_row($sql, "ARRAY_A");
```

### 🔵 XSS — `woo-paytm.php:343` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woo-paytm.php
+++ b/woo-paytm.php
@@ -343 +343 @@
+        // FIX: esc_html( $_POST['paytm_woo_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
         if (!wp_verify_nonce($_POST['paytm_woo_nonce'], 'paytm_woo_nonce')) die('You are not authorised!');
```

---

```
======================================
Round Summary

Target:          paytm-payments
Version:         2.8.8
Finding:         sqli via wpdb->get_row
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      return $wpdb->get_row($sql, "ARRAY_A");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
