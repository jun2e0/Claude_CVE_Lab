# Vulnerability Scan Report — `cf7-conditional-fields` v2.7.10

- Generated: 2026-07-28 14:40:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f2a956c0dcbd7985e7c8a9672166741f9fe0dcb7fe1715ced44500167c606e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin.php:132` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -132 +132 @@
+// FIX: esc_html( $wpcf7cf_entries )   /* or esc_attr / wp_kses_post depending on context */
 <textarea id="wpcf7cf-settings-text" name="wpcf7cf-settings-text"><?php echo CF7CF::serializeConditions($wpcf7cf_entries) ?></textarea>
```

---

```
======================================
Round Summary

Target:          cf7-conditional-fields
Version:         2.7.10
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <textarea id="wpcf7cf-settings-text" name="wpcf7cf-settings-text"><?php echo CF7
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
