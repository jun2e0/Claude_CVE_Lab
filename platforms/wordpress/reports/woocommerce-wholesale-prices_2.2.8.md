# Vulnerability Scan Report — `woocommerce-wholesale-prices` v2.2.8

- Generated: 2026-07-23 10:41:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ad0f2bc28963ef33b45d48e6be1803964f3ec3a1ee6aab4ef5c08674056433a7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wwp-admin-settings.php:1940` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wwp_new_settings_notice_hide`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wwp_new_settings_notice_hide() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wwp-bootstrap.php:545` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wwp_getting_started_notice_hide`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wwp_getting_started_notice_hide() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wwp-marketing.php:381` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wwp_request_review_response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_request_review_response() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wwp-marketing.php:382` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wwp_hide_acfwf_install_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wwp_hide_acfwf_install_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-wholesale-prices
Version:         2.2.8
Finding:         broken_access_control via authed-ajax:wwp_new_settings_notice_hide
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wwp_new_settings_notice_hide -> wwp_new_settings_notice_hide()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
