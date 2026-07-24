# Vulnerability Scan Report — `social-media-feather` v2.2.4

- Generated: 2026-07-24 06:41:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `affbbc61a2a286961415b015e5fa06f32bbba4a4fb8160101240355b6a567fc9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `synved-connect/synved-connect.php:147` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smf_ajax_hide_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax synved_hide_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          social-media-feather
Version:         2.2.4
Finding:         broken_access_control via authed-ajax:smf_ajax_hide_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_smf_ajax_hide_review -> synved_hide_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
