# Vulnerability Scan Report — `affiliatewp-affiliate-product-rates` v1.2.1

- Generated: 2026-08-19 05:35:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aef95e2feee34e4531aa35a8c19962dc65c407170d693e33e54fa3eebe05bbbe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-admin.php:215` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -215 +215 @@
+// FIX: esc_html( $integration_key )   /* or esc_attr / wp_kses_post depending on context */
 <select id="product_rates[<?php echo $integration_key;?>][<?php echo $count; ?>]" name="product_rates[<?php echo $integration_key;?>][<?php echo $count; ?>][products][]" data-placeholder="<?php _e( 'Select Product', '' ); ?>" multiple="multiple" class="apr-select-multiple" style="width: 75%">
```

### 🟢 XSS — `includes/class-admin.php:237` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -237 +237 @@
+// FIX: esc_html( $integration_key )   /* or esc_attr / wp_kses_post depending on context */
 <input name="product_rates[<?php echo $integration_key; ?>][<?php echo $count; ?>][rate]" type="text" value="" class="test" />
```

---

```
======================================
Round Summary

Target:          affiliatewp-affiliate-product-rates
Version:         1.2.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <select id="product_rates[<?php echo $integration_key;?>][<?php echo $count; ?>]
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
