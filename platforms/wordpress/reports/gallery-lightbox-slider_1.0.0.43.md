# Vulnerability Scan Report — `gallery-lightbox-slider` v1.0.0.43

- Generated: 2026-08-02 04:39:41Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `95d194007618c7ec9350f7f789d609576e11fb9fe16dcbfea5a7f89a4d875a94`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/glg-functions.php:248` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:glg_hide_notify`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax glg_hide_notify() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gallery-lightbox-slider
Version:         1.0.0.43
Finding:         broken_access_control via authed-ajax:glg_hide_notify
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_glg_hide_notify -> glg_hide_notify()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
