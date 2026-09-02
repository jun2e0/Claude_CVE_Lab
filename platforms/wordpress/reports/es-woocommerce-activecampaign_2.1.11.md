# Vulnerability Scan Report — `es-woocommerce-activecampaign` v2.1.11

- Generated: 2026-09-02 23:33:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e16934a81bead749735c98a24fb642362a24000f01270e2be7067315ed89f107`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `class-es-wc-integration-activecampaign.php:1060` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class-es-wc-integration-activecampaign.php
+++ b/class-es-wc-integration-activecampaign.php
@@ -1060 +1060 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><strong>'.__('ActiveCampaign Subscribe Opt In').':</strong> <br/>' . get_post_meta( $order->get_id(), 'es_wc_activecampaign_opt_in', true ) . '</p>';
```

---

```
======================================
Round Summary

Target:          es-woocommerce-activecampaign
Version:         2.1.11
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<p><strong>'.__('ActiveCampaign Subscribe Opt In').':</strong> <br/>' . ge
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
