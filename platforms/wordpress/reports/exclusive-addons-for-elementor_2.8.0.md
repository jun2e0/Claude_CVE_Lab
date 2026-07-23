# Vulnerability Scan Report — `exclusive-addons-for-elementor` v2.8.0

- Generated: 2026-07-23 03:23:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `702961b9ab33adfde833b6a037a03b1fbce9412d550d344ac9bae35707fe6bd5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `base.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exad_facebook_feed_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax exad_facebook_feed_ajax() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/dashboard-settings.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exad_ajax_save_elements_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_elements_setting_function() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          exclusive-addons-for-elementor
Version:         2.8.0
Finding:         broken_access_control via authed-ajax:exad_facebook_feed_action
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_exad_facebook_feed_action -> exad_facebook_feed_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
