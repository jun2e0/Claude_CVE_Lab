# Vulnerability Scan Report — `hide-wp` v1.0.5

- Generated: 2026-09-30 04:09:33Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ba5f133ac19a4219ee960595012b99a842c60e62fdd1a0cf3a03eec5f895035`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `hide-wp-admin.php:513` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/hide-wp-admin.php
+++ b/hide-wp-admin.php
@@ -513 +513 @@
+        // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
         echo "<a class='nav-tab$class' href='?page=hide_wp&tab=$tab' title='".$tabs_hints[$tab]."'>$name</a>";
```

---

```
======================================
Round Summary

Target:          hide-wp
Version:         1.0.5
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo "<a class='nav-tab$class' href='?page=hide_wp&tab=$tab' title='".$tabs_hint
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
