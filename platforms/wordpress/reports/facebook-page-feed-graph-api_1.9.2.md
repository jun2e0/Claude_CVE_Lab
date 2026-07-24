# Vulnerability Scan Report — `facebook-page-feed-graph-api` v1.9.2

- Generated: 2026-07-24 00:20:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e3410213d12a8556650a69f094944714407eb722562a17091fd61cf769d82bf6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-mongoose-page-plugin.php:257` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:facebook_page_plugin_remove_donate_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax remove_donate_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          facebook-page-feed-graph-api
Version:         1.9.2
Finding:         broken_access_control via authed-ajax:facebook_page_plugin_remove_donate_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_facebook_page_plugin_remove_donate_notice -> remove_donate_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
