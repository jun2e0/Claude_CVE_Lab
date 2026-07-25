# Vulnerability Scan Report — `custom-iframe` v2.0.3

- Generated: 2026-07-25 01:44:28Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `8e62877191d8078c22a17c6a7507b0a0be453d9c6d98e926facfd1e08d1861d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-assets-manager.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_custom_iframe_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_custom_iframe_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-assets-manager.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_custom_iframe_pro_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_custom_iframe_pro_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-assets-manager.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:custif_dismiss_rating_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax custif_dismiss_rating_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-assets-manager.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:custif_remind_later_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax custif_remind_later_rating() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          custom-iframe
Version:         2.0.3
Finding:         broken_access_control via authed-ajax:dismiss_custom_iframe_notice
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_custom_iframe_notice -> dismiss_custom_iframe_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
