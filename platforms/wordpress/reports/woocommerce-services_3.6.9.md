# Vulnerability Scan Report — `woocommerce-services` v3.6.9

- Generated: 2026-07-23 01:35:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `070e386da85046eacf16aa5744470e89e7156a9aa73ecc41a405526dbe4f5829`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-wc-connect-migration-survey.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcs_migration_survey_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_survey_submission() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-wc-connect-migration-survey.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcs_migration_survey_track_display`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_survey_display_tracking() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-services
Version:         3.6.9
Finding:         broken_access_control via authed-ajax:wcs_migration_survey_submit
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wcs_migration_survey_submit -> handle_survey_submission()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
