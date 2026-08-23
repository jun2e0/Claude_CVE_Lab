# Vulnerability Scan Report — `modula-foo-migrator` v1.0.1

- Generated: 2026-08-23 09:47:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6694583b08de5c7cfefaedcfbffa557854f32ddb3185842207e44c4ba3739aa5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-modula-foo-migrator.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_importer_foogallery_gallery_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax foogallery_gallery_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-modula-foo-migrator.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_importer_foogallery_gallery_imported_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_imported() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          modula-foo-migrator
Version:         1.0.1
Finding:         broken_access_control via authed-ajax:modula_importer_foogallery_gallery_import
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_modula_importer_foogallery_gallery_import -> foogallery_gallery_import()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
