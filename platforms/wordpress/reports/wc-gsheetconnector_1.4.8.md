# Vulnerability Scan Report — `wc-gsheetconnector` v1.4.8

- Generated: 2026-07-27 02:46:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ca48b0907c5ca8228d98eecc74e0dceb399563746c2e6b439ee2dee5d7499085`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 8 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gsheetconnector-processes.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcgsc_verify_integration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcgsc_verify_integration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gsheetconnector-processes.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcgsc_deactivate_integration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcgsc_deactivate_integration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gsheetconnector-processes.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcgsc_sync_google_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcgsc_sync_google_account() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/pages/integration/class-wc-gsheetconnector-processes.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcgsc_verify_integration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcgsc_verify_integration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/pages/integration/class-wc-gsheetconnector-processes.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcgsc_deactivate_integration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcgsc_deactivate_integration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/pages/integration/class-wc-gsheetconnector-processes.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcgsc_sync_google_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcgsc_sync_google_account() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/pages/woocommerce-data-settings/class-wc-gsheetconnector-services.php:406` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcgsc_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcgsc_dismiss_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/pages/woocommerce-data-settings/class-wc-gsheetconnector-services.php:407` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcgsc_snooze_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcgsc_snooze_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wc-gsheetconnector
Version:         1.4.8
Finding:         broken_access_control via authed-ajax:wcgsc_verify_integration
Status:          authz_review
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wcgsc_verify_integration -> wcgsc_verify_integration()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
