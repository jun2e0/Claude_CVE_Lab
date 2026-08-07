# Vulnerability Scan Report — `wps-child-theme-generator` v1.5.5.2

- Generated: 2026-08-07 09:54:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d6603002be2013bf6191b0204d08880623f0ba3540710d20610296bca5c6e273`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `classes/helpers.php:92` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches copy with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/classes/helpers.php
+++ b/classes/helpers.php
@@ -92 +92 @@
+					// FIX: sanitize_file_name( basename( $thumbnail_path ) ) + base-dir containment check
 					copy( $thumbnail_path, $dir_name . '/screenshot.' . $ext );
```

### 🔶 FILE_UPLOAD — `classes/helpers.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in create_child_theme (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `classes/helpers.php:295` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in _registered_widgets - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wps-child-theme-generator
Version:         1.5.5.2
Finding:         path_traversal via copy
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      copy( $thumbnail_path, $dir_name . '/screenshot.' . $ext );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
