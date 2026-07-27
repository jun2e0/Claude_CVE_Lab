# Vulnerability Scan Report — `no-gutenberg` v2.1.2

- Generated: 2026-07-27 10:25:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `09e99e15895d9a92c2e08b1daadde926a260f8d25c70c1ba788dad1d41cd6aa2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `no-gutenberg.php:409` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ayudawp_dismiss_fse_warning`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ayudawp_handle_dismiss_fse_warning() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          no-gutenberg
Version:         2.1.2
Finding:         broken_access_control via authed-ajax:ayudawp_dismiss_fse_warning
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ayudawp_dismiss_fse_warning -> ayudawp_handle_dismiss_fse_warning()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
