# Vulnerability Scan Report — `flying-analytics` v2.0.0

- Generated: 2026-07-28 01:49:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8d7d4ab4dc5c89fb7ec2bf2fe38b3212b4a7f86183c3cd23c43948b635cec0b3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `settings/settings.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings/settings.php
+++ b/settings/settings.php
@@ -51 +51 @@
+// FIX: esc_html( $disable_on_login )   /* or esc_attr / wp_kses_post depending on context */
 <input name="disable_on_login" type="checkbox" value="1" <?php if($disable_on_login) echo "checked"; ?>>
```

---

```
======================================
Round Summary

Target:          flying-analytics
Version:         2.0.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <input name="disable_on_login" type="checkbox" value="1" <?php if($disable_on_lo
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
