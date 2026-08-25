# Vulnerability Scan Report — `modula-photoblocks-gallery-migrator` v1.0.0

- Generated: 2026-08-25 04:10:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c69e1c54bd0f0edda9e5407259d21275c93a20b13d6e201e489925ca0e333744`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-modula-photoblocks-migrator.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_importer_photoblocks_gallery_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax photoblocks_gallery_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-modula-photoblocks-migrator.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_importer_photoblocks_gallery_imported_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_imported() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          modula-photoblocks-gallery-migrator
Version:         1.0.0
Finding:         broken_access_control via authed-ajax:modula_importer_photoblocks_gallery_import
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_modula_importer_photoblocks_gallery_import -> photoblocks_gallery_import
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
