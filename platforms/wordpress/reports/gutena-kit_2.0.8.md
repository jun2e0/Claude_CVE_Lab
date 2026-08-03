# Vulnerability Scan Report — `gutena-kit` v2.0.8

- Generated: 2026-08-03 07:43:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eaf715e8a8e3dcf3241d0c04f219f8eb4b88c40c30be064cfe39851a75053c4f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/demo-import/merlin/class-merlin.php:339` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:merlin_child_theme`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax generate_child() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gutena-kit
Version:         2.0.8
Finding:         broken_access_control via authed-ajax:merlin_child_theme
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_merlin_child_theme -> generate_child()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
