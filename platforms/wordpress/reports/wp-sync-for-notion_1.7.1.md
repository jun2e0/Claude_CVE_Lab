# Vulnerability Scan Report — `wp-sync-for-notion` v1.7.1

- Generated: 2026-07-27 04:39:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b5ff73d80f06e474513541cfb48950cca5a24a321021b6408683aabff5f6f7d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/metaboxes/class-notion-wp-sync-metabox-import-infos.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:notion_wp_sync_trigger_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax trigger_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-sync-for-notion
Version:         1.7.1
Finding:         broken_access_control via authed-ajax:notion_wp_sync_trigger_update
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_notion_wp_sync_trigger_update -> trigger_update()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
