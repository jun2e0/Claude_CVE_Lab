# Vulnerability Scan Report — `gsheetconnector-ninja-forms` v2.0.2

- Generated: 2026-07-27 13:18:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `16f8815ca3ce62e02b44241535a773f0ac3aac343ccd0e20f195f64d8513010f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 6 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `gsheetconnector-ninjaforms.php:177` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:verify_njforms_gs_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax verify_njforms_gs_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-njform-adds.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njform_gs_set_auth_expired_adds_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax njform_gs_set_auth_expired_adds_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-njform-adds.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njform_gs_close_auth_expired_adds_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax njform_gs_close_auth_expired_adds_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-njforms-integration.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deactivate_nj_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deactivate_nj_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-njforms-integration.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:set_upgrade_notification_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax set_upgrade_notification_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-njforms-integration.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:close_upgrade_notification_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax close_upgrade_notification_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gsheetconnector-ninja-forms
Version:         2.0.2
Finding:         broken_access_control via authed-ajax:verify_njforms_gs_integation
Status:          authz_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_verify_njforms_gs_integation -> verify_njforms_gs_integation()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
