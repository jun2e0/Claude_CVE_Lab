# Vulnerability Scan Report — `insert-headers-and-footers` v2.3.7

- Generated: 2026-07-17 02:29:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dab6f31d8038aa6c4e8927722aa01b367668ce06f0ec12eb4039e5a8ae40617a`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/admin/pages/class-wpcode-admin-page-snippet-manager.php:1241` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/class-wpcode-admin-page-snippet-manager.php
+++ b/includes/admin/pages/class-wpcode-admin-page-snippet-manager.php
@@ -1241 +1241 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		<?php echo $this->get_checkbox_toggle( $active, 'wpcode_active' ); ?>
```

---

```
======================================
Round Summary

Target:          insert-headers-and-footers
Version:         2.3.7
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php echo $this->get_checkbox_toggle( $active, 'wpcode_active' ); ?>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
