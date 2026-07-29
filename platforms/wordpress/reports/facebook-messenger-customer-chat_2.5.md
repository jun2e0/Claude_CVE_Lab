# Vulnerability Scan Report — `facebook-messenger-customer-chat` v2.5

- Generated: 2026-07-29 14:09:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `65685d10e147bce0ac6554aedf66c5468344b2df571916030d03cb117cc774f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `options.php:251` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -251 +251 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <div id="fbmcc-page-params" class="fbmcc-card card <?php echo ! get_option( 'fbmcc_pageID' ) ? 'hidden' : ''; ?>">
```

### 🟢 XSS — `options.php:300` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -300 +300 @@
+// FIX: esc_html( $page_types )   /* or esc_attr / wp_kses_post depending on context */
 <div class="fbmcc-deploymentMenu <?php echo ( ! $page_types || '1' === $page_types['all'] ) ? 'hidden' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          facebook-messenger-customer-chat
Version:         2.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <div id="fbmcc-page-params" class="fbmcc-card card <?php echo ! get_option( 'fbm
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
