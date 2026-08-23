# Vulnerability Scan Report — `modula-envira-migrator` v1.0.0

- Generated: 2026-08-23 22:35:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c9550ab563b356b9eeead492d0a97541c7d5927c4cf1f302d263b0a5e9c7f67d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-modula-envira-migrator.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_importer_envira_gallery_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax envira_gallery_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-modula-envira-migrator.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_importer_envira_gallery_imported_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_imported() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          modula-envira-migrator
Version:         1.0.0
Finding:         broken_access_control via authed-ajax:modula_importer_envira_gallery_import
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_modula_importer_envira_gallery_import -> envira_gallery_import()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
