# Vulnerability Scan Report — `disable-cart-fragments` v2.4.1

- Generated: 2026-08-12 02:07:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `555b97ecf51c2fa00b3c0836d80542884116e39607f51cef3759f208fe30bc86`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `DCF_Notice_Manager.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/DCF_Notice_Manager.php
+++ b/DCF_Notice_Manager.php
@@ -55 +55 @@
+                    // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div class="notice dcf-notice notice-' . $type . ' ' . ( $is_dismissible ? 'is-dismissible' : null ) . '" data-notice-action="' . $action . '" data-notice-id="' . $id . '">' . $text . '</div>';
```

---

```
======================================
Round Summary

Target:          disable-cart-fragments
Version:         2.4.1
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<div class="notice dcf-notice notice-' . $type . ' ' . ( $is_dismissible ?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
