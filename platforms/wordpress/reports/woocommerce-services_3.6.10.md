# Vulnerability Scan Report — `woocommerce-services` v3.6.10

- Generated: 2026-07-31 01:05:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `75a5df1b63c92b96035d0c3bb926d911a288f37ca11e70a75ae54b2d48ce9bf7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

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
Version:         3.6.10
Finding:         broken_access_control via authed-ajax:wcs_migration_survey_submit
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wcs_migration_survey_submit -> handle_survey_submission()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
