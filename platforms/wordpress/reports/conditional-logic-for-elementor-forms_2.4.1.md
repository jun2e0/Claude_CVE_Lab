# Vulnerability Scan Report — `conditional-logic-for-elementor-forms` v2.4.1

- Generated: 2026-07-20 14:52:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `690e1c7cee8060871e95f0327dadcb4f41f3d2570d823b08989c5060a844c86e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `yeekit/document.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yeekit_dismiss_noty`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_noty() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          conditional-logic-for-elementor-forms
Version:         2.4.1
Finding:         broken_access_control via authed-ajax:yeekit_dismiss_noty
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_yeekit_dismiss_noty -> dismiss_noty()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
