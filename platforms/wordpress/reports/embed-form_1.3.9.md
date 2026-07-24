# Vulnerability Scan Report — `embed-form` v1.3.9

- Generated: 2026-07-24 01:56:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e5f411d013a05208ba1ec650edb033fb1ceb3cf6d9b64ffdbd06a250fe23080`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `jotform-wp-embed.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jotform-ai-chatbot_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismissNewPluginNotification() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          embed-form
Version:         1.3.9
Finding:         broken_access_control via authed-ajax:jotform-ai-chatbot_dismiss_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_jotform-ai-chatbot_dismiss_notice -> dismissNewPluginNotification()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
