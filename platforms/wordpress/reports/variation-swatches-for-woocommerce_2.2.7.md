# Vulnerability Scan Report — `variation-swatches-for-woocommerce` v2.2.7

- Generated: 2026-07-23 13:03:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `73ece22890e3e5f8ae5ff3200798e7e515a4501f2233539daf42f6989e25320d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `templates/admin/partials/dashboard-menu.php:8` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin/partials/dashboard-menu.php
+++ b/templates/admin/partials/dashboard-menu.php
@@ -8 +8 @@
+               // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                class="<?php echo isset( $_GET['page'] ) && $_GET['page'] == $addon_page_slug ? 'active-desh-menu' : ''; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-admin.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_black_friday_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_black_friday_banner() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          variation-swatches-for-woocommerce
Version:         2.2.7
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      class="<?php echo isset( $_GET['page'] ) && $_GET['page'] == $addon_page_slug ? 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
