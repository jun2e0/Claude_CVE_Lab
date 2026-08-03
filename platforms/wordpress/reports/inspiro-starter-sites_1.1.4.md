# Vulnerability Scan Report — `inspiro-starter-sites` v1.1.4

- Generated: 2026-08-03 00:07:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `72e87da6ca869acb88bdce5a41ac9d220996a48677e9dc4c33193201aa30dc44`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `components/starter-content-notice.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:inspiro_dismiss_starter_content_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `components/importer/inc/InspiroStarterSitesImporter.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:inspiro_starter_sites_import_demo_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax import_demo_data_ajax_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `components/importer/inc/InspiroStarterSitesImporter.php:161` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:inspiro_starter_sites_delete_imported_demo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_imported_demo_ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `components/importer/inc/InspiroStarterSitesImporter.php:164` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:inspiro_starter_sites_demo_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax demo_feedback_ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          inspiro-starter-sites
Version:         1.1.4
Finding:         broken_access_control via authed-ajax:inspiro_dismiss_starter_content_notice
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_inspiro_dismiss_starter_content_notice -> dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
