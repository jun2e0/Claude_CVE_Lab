# Vulnerability Scan Report — `dr-widgets-blocks` v1.1.6

- Generated: 2026-08-04 00:54:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fca5fbc1a83a3e5ae51637e2f389e16b0f9f2f6e72e5ca87761848057cc30fdd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/functions/AjaxFunctions.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dr_widgets_blocks_save_block_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_block_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/functions/AjaxFunctions.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dr_widgets_blocks_save_widget_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_widget_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dr-widgets-blocks
Version:         1.1.6
Finding:         broken_access_control via authed-ajax:dr_widgets_blocks_save_block_settings
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dr_widgets_blocks_save_block_settings -> save_block_settings()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
