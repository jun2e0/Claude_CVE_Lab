# Vulnerability Scan Report — `decorator-woocommerce-email-customizer` v2.1.7

- Generated: 2026-07-23 10:46:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `104d768c7e0c6cdfd7feede51d17cdfe4e9e93e54e08493944ba589ce03ef797`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 7 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-wt-decorator-bfcm-banner.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_decorator_dismiss_bfcm`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ema_dismiss_bfcm_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/rp-decorator-customizer.class.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rp_decorator_set_as_default`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wt_decorator_set_as_default() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/rp-decorator-customizer.class.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rp_decorator_delete_autosave_post`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wt_decorator_delete_autosave_post() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/rp-decorator-customizer.class.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_send_test_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wt_ajax_send_user_email() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/rp-decorator-customizer.class.php:99` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_apply_prebult_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wt_apply_prebult_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/storefrog/class-storefrog-connector.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sf_disconnect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax disconnect_storefrog() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/storefrog/class-storefrog-connector.php:130` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sf_set_first_time_connect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax set_first_time_connect() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          decorator-woocommerce-email-customizer
Version:         2.1.7
Finding:         broken_access_control via authed-ajax:wt_decorator_dismiss_bfcm
Status:          authz_review
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wt_decorator_dismiss_bfcm -> ema_dismiss_bfcm_banner()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
