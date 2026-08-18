# Vulnerability Scan Report — `turitop-booking-system` v1.0.20

- Generated: 2026-08-18 00:46:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `911e05bc7d5760953e944b7c210c8e8d6c8ac39ff0f6f39e2814c4e6943264cf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin-settings-page/class-turitop-booking-system-synchronization.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin-settings-page/class-turitop-booking-system-synchronization.php
+++ b/admin-settings-page/class-turitop-booking-system-synchronization.php
@@ -367 +367 @@
+					// FIX: esc_html( $_REQUEST['tbs_num'] )   /* or esc_attr / wp_kses_post depending on context */
 					<h2><span class="dashicons dashicons-yes"></span><?php echo esc_html( sanitize_text_field( wp_unslash( $_REQUEST['tbs_num'] ) ) ) . ' ' . esc_html_x( 'services has been syncrhonized', 'turitop settings', 'turitop-booking-system' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only. ?></h2>
```

---

```
======================================
Round Summary

Target:          turitop-booking-system
Version:         1.0.20
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
