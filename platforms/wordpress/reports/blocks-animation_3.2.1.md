# Vulnerability Scan Report — `blocks-animation` v3.2.1

- Generated: 2026-07-27 09:54:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `72b35fd4a3d70fcb2277ccaa628718d97f566e5717e916fa4be445e3dc7cd320`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-blocks-animation.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:otter_animation_dismiss_welcome_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_welcome_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          blocks-animation
Version:         3.2.1
Finding:         broken_access_control via authed-ajax:otter_animation_dismiss_welcome_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_otter_animation_dismiss_welcome_notice -> remove_welcome_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
