# Vulnerability Scan Report — `manage` v1.0.8

- Generated: 2026-07-29 05:22:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ffcc605aa8db5aa0c889dfa5837317150c6851ac4e1fe87c531a45b47e4be23e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `modules/api/classes/temp-backup.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $destination/$source)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/modules/api/classes/temp-backup.php
+++ b/modules/api/classes/temp-backup.php
@@ -168 +168 @@
+// FIX: sanitize_file_name( basename( $item ) ) + base-dir containment check
 if ( ! copy( $item, $target ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/core/components/pointers.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:manage_pointer_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointers() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          manage
Version:         1.0.8
Finding:         path_traversal via copy
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if ( ! copy( $item, $target ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
