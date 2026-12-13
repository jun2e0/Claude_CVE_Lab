# Vulnerability Scan Report — `wedos-online-monitoring` v1.0.10

- Generated: 2026-12-12 11:39:19Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `215d0d019a60f80276dd061d70fbbe4b9444935d62363c30e212ca275ba55a1f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `lib/DashboardPage.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/DashboardPage.php
+++ b/lib/DashboardPage.php
@@ -129 +129 @@
+        // FIX: esc_html( $_GET['pair'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="hidden" name="pair" value="'.esc_html($_GET['pair']).'">';
```

---

```
======================================
Round Summary

Target:          wedos-online-monitoring
Version:         1.0.10
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
