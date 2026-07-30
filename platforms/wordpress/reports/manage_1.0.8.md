# Vulnerability Scan Report — `manage` v1.0.8

- Generated: 2026-07-30 01:23:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ffcc605aa8db5aa0c889dfa5837317150c6851ac4e1fe87c531a45b47e4be23e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `modules/api/classes/temp-backup.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $destination/$source)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/modules/api/classes/temp-backup.php
+++ b/modules/api/classes/temp-backup.php
@@ -168 +168 @@
+// FIX: sanitize_file_name( basename( $item ) ) + base-dir containment check
 if ( ! copy( $item, $target ) ) {
```

### ⚫ BROKEN_ACCESS_CONTROL — `modules/core/components/pointers.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:manage_pointer_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax dismiss_pointers() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          manage
Version:         1.0.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
