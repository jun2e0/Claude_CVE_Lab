# Vulnerability Scan Report — `product-assembly-cost` v3.7

- Generated: 2026-09-06 22:35:00Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ccc1861dab54d1a5740a2ed858458aed1c206998178eacf42498be2993fdc19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-wc-product-extra-service-assembly.php:629` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-product-extra-service-assembly.php
+++ b/includes/class-wc-product-extra-service-assembly.php
@@ -629 +629 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 <label><?php echo apply_filters( 'product_assembly_cost_message', $message, $product ); ?></label>
```

### 🟢 XSS — `includes/class-wc-product-extra-service-assembly.php:650` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-product-extra-service-assembly.php
+++ b/includes/class-wc-product-extra-service-assembly.php
@@ -650 +650 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 <label><?php echo apply_filters( 'product_assembly_cost_message', $message, $product ); ?></label>
```

---

```
======================================
Round Summary

Target:          product-assembly-cost
Version:         3.7
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <label><?php echo apply_filters( 'product_assembly_cost_message', $message, $pro
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
