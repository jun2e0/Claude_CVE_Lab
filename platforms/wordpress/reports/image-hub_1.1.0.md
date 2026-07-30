# Vulnerability Scan Report — `image-hub` v1.1.0

- Generated: 2026-07-30 00:42:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dde64f8a76b0907233fb354a4e21195b17d284a097ff26bc3e768988b0f9d46b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/src/Settings.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:image_hub_update_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax image_hub_update_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-hub
Version:         1.1.0
Finding:         broken_access_control via authed-ajax:image_hub_update_settings
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_image_hub_update_settings -> image_hub_update_settings()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
