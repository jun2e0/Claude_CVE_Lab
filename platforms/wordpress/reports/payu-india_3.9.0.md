# Vulnerability Scan Report — `payu-india` v3.9.0

- Generated: 2026-07-23 12:17:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38819ff7748e29923dd96727c707e03d03655a3c3028a1a074541d36763c783f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `includes/payu-refund-process.php:246` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/payu-refund-process.php
+++ b/includes/payu-refund-process.php
@@ -246 +246 @@
+// FIX: json_decode($total_tax) OR unserialize($total_tax, ['allowed_classes' => false])
 $total_tax = maybe_unserialize($tax_data[0]);
```

### 🟢 SQLI — `includes/payu-refund-process.php:351` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/payu-refund-process.php
+++ b/includes/payu-refund-process.php
@@ -351 +351 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 $order_id = $wpdb->get_var(
```

---

```
======================================
Round Summary

Target:          payu-india
Version:         3.9.0
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $total_tax = maybe_unserialize($tax_data[0]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
