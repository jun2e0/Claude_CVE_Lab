# Vulnerability Scan Report — `yikes-inc-easy-custom-woocommerce-product-tabs` v1.8.6

- Generated: 2026-07-29 09:47:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9d9d6f3884117a1be6fa62124b573e26cb3a0f85891af80aae4cec2d0ec6041`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/class.yikes-woo-generate-html.php:50` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class.yikes-woo-generate-html.php
+++ b/admin/class.yikes-woo-generate-html.php
@@ -50 +50 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->display_yikes_number_of_tabs( count( $tab_data ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class.yikes-woo-saved-tabs.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yikes_woo_save_tab_as_reusable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax yikes_woo_save_tab_as_reusable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          yikes-inc-easy-custom-woocommerce-product-tabs
Version:         1.8.6
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $this->display_yikes_number_of_tabs( count( $tab_data ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
