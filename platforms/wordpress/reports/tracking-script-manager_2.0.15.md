# Vulnerability Scan Report — `tracking-script-manager` v2.0.15

- Generated: 2026-07-19 07:51:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `059914ea230a07d80e33beba505566dd4ca7390afac2500ebc540863a6c43b00`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `tracking-scripts-manager.php:490` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tracking-scripts-manager.php
+++ b/tracking-scripts-manager.php
@@ -490 +490 @@
+																								// FIX: esc_html( $script_code )   /* or esc_attr / wp_kses_post depending on context */
 																								echo stripslashes(html_entity_decode(base64_decode($script_code), ENT_QUOTES, 'cp1252'));
```

---

```
======================================
Round Summary

Target:          tracking-script-manager
Version:         2.0.15
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo stripslashes(html_entity_decode(base64_decode($script_code), ENT_QUOTES, 'c
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
