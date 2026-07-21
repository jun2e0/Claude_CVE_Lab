# Vulnerability Scan Report — `product-size-chart-for-woo` v2.1.4

- Generated: 2026-07-20 16:29:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0747e0ba01a3b7463f4fa6f7a85a565a7f1581ebabdaeab5f1528c80c7de06c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/size-chart.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/size-chart.php
+++ b/admin/size-chart.php
@@ -358 +358 @@
+// FIX: esc_html( $pscw_assign )   /* or esc_attr / wp_kses_post depending on context */
 <div class="pscw_assign_pane <?php echo 'products' === $pscw_assign ? 'active' : '' ?>"
```

### 🟢 XSS — `admin/size-chart.php:377` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/size-chart.php
+++ b/admin/size-chart.php
@@ -377 +377 @@
+// FIX: esc_html( $pscw_assign )   /* or esc_attr / wp_kses_post depending on context */
 <div class="pscw_assign_pane <?php echo 'product_cat' === $pscw_assign ? 'active' : '' ?>"
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/setup-wizard.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pscw_setup_wizard`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pscw_ajax_setup_wizard() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/customizer/customizer.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pscw_save_size_chart_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax pscw_save_size_chart_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          product-size-chart-for-woo
Version:         2.1.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <div class="pscw_assign_pane <?php echo 'products' === $pscw_assign ? 'active' :
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
