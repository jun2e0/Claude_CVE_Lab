# Vulnerability Scan Report — `modula-photoblocks-gallery-migrator` v1.0.0

- Generated: 2026-09-01 05:24:55Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c69e1c54bd0f0edda9e5407259d21275c93a20b13d6e201e489925ca0e333744`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ BROKEN_ACCESS_CONTROL — `includes/class-modula-photoblocks-migrator.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:modula_importer_photoblocks_gallery_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax photoblocks_gallery_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/class-modula-photoblocks-migrator.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:modula_importer_photoblocks_gallery_imported_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax update_imported() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          modula-photoblocks-gallery-migrator
Version:         1.0.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
