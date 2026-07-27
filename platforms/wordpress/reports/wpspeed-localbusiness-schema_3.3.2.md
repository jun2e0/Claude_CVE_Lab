# Vulnerability Scan Report — `wpspeed-localbusiness-schema` v3.3.2

- Generated: 2026-07-27 13:14:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `788df31ebc2f126a77d8d2e5d051cc3e301c4967faadf6e9fe1ade09c8cf9b96`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wpspeed-localbusiness-schema.php:991` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_pro_version_notification_jsonld`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax dismiss_pro_version_notification_jsonld() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpspeed-localbusiness-schema
Version:         3.3.2
Finding:         broken_access_control via authed-ajax:dismiss_pro_version_notification_jsonld
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_pro_version_notification_jsonld -> dismiss_pro_version_notificat
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
