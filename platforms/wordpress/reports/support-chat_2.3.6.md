# Vulnerability Scan Report — `support-chat` v2.3.6

- Generated: 2026-07-25 02:39:28Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `426a5cc5b3205aff2e3d221a7731df82babb626c992e690b0eaf1e9788be00fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/WpSaioAjax.class.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsaio_review_tracked`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax track_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          support-chat
Version:         2.3.6
Finding:         broken_access_control via authed-ajax:wpsaio_review_tracked
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpsaio_review_tracked -> track_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
