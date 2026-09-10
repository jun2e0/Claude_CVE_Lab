# Vulnerability Scan Report — `htaccess-file-editor` v1.0.22

- Generated: 2026-09-10 04:48:21Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2eac827b79149daa263137d121729b8416ad698536dacf3b3e82f90e5cb44e67`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ PHP_OBJECT_INJECTION — `includes/functions.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=htaccess_file_editor_backup_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `includes/functions.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=htaccess_file_editor_backup_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          htaccess-file-editor
Version:         1.0.22
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
