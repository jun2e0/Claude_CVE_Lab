# Vulnerability Scan Report — `cf7-google-sheets-connector` v5.1.7

- Generated: 2026-07-23 12:14:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e7b4f344f4c43d3767f9a47ab62facdc17209eab99c8e6a12cf651aaee32e69f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 6 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `google-sheet-connector.php:151` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_gs_cf7db_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_gs_cf7db_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-service.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:verify_gs_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax verify_gs_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-service.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deactivate_gs_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deactivate_gs_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-service.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscf7_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscf7_dismiss_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-service.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscf7_snooze_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscf7_snooze_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-service.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_method_api_cf7`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_method_api_cf7() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cf7-google-sheets-connector
Version:         5.1.7
Finding:         broken_access_control via authed-ajax:save_gs_cf7db_setting
Status:          authz_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_save_gs_cf7db_setting -> save_gs_cf7db_setting()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
