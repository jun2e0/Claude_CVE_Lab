# Vulnerability Scan Report — `draw-attention` v2.1.6

- Generated: 2026-07-26 12:51:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `13d8b366f4cef49c8b2591b2610f66ed3485b44eab4e25f7306a28d8e25f639d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `public/includes/import-export.php:180` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/includes/import-export.php
+++ b/public/includes/import-export.php
@@ -180 +180 @@
+// FIX: esc_html( $export_json )   /* or esc_attr / wp_kses_post depending on context */
 <textarea cols="100" rows="20"><?php echo $export_json; ?></textarea>
```

---

```
======================================
Round Summary

Target:          draw-attention
Version:         2.1.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <textarea cols="100" rows="20"><?php echo $export_json; ?></textarea>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
