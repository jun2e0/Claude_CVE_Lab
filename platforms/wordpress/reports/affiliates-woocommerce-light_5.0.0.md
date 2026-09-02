# Vulnerability Scan Report — `affiliates-woocommerce-light` v5.0.0

- Generated: 2026-09-02 23:34:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `decc9ad6731fd800b3a909283628adc3191ef6e560aa6e01ab164e1607fc11d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `affiliates-woocommerce-light.php:324` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/affiliates-woocommerce-light.php
+++ b/affiliates-woocommerce-light.php
@@ -324 +324 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::PLUGIN_OPTIONS, $options );
```

### 🟢 XSS — `affiliates-woocommerce-light.php:380` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/affiliates-woocommerce-light.php
+++ b/affiliates-woocommerce-light.php
@@ -380 +380 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

---

```
======================================
Round Summary

Target:          affiliates-woocommerce-light
Version:         5.0.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( self::PLUGIN_OPTIONS, $options );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
