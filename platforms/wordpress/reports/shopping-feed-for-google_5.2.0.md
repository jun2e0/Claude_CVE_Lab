# Vulnerability Scan Report — `shopping-feed-for-google` v5.2.0

- Generated: 2026-07-19 07:47:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `291326ae41998d2baaef8cd97e9a58e3537e877be57fd5fb107bf83c14524348`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `shopping-feed-for-google.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gsf_wp_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler registerStoreGSF() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `shopping-feed-for-google.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gsf_wp_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax registerStoreGSF() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-wp-gsf-admin-notification.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gsf_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gsf_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-wp-gsf-product-status.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:refresh_product_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax gsfwc_ajax_refresh_product_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          shopping-feed-for-google
Version:         5.2.0
Finding:         broken_access_control via unauth-ajax:gsf_wp_action
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      gsf_wp_action -> registerStoreGSF()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
