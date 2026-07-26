# Vulnerability Scan Report — `turbo-addons-elementor` v1.9.2

- Generated: 2026-07-26 11:52:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `daeba6f31358dd329741c0d2ba6f633282183294668e2a17ea792c6028d39cef`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax/trad-post-like-ajax.php:5` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:trad_post_vote`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax trad_handle_post_vote() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `libs/lib/index.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:trad_turbo_addon_process_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          turbo-addons-elementor
Version:         1.9.2
Finding:         broken_access_control via authed-ajax:trad_post_vote
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_trad_post_vote -> trad_handle_post_vote()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
