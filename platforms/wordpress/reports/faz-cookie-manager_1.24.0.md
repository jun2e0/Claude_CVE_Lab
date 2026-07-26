# Vulnerability Scan Report — `faz-cookie-manager` v1.24.0

- Generated: 2026-07-26 07:35:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d05f938b325ccf1860f450e30516e07298b75a6dc64b40a04fc0c1cf0949ee9d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `includes/class-geolocation.php:635` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $edition)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/class-geolocation.php
+++ b/includes/class-geolocation.php
@@ -635 +635 @@
+// FIX: sanitize_file_name( basename( $entry ) ) + base-dir containment check
 if ( ! copy( $entry->getPathname(), $staged ) ) {
```

### 🟢 PATH_TRAVERSAL — `includes/class-geolocation.php:667` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $edition)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/class-geolocation.php
+++ b/includes/class-geolocation.php
@@ -667 +667 @@
+// FIX: sanitize_file_name( basename( $staged ) ) + base-dir containment check
 if ( ! @rename( $staged, $dest ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename -- intentional atomic same-dir swap; WP_Filesystem has no atomic move.
```

### 🟢 PATH_TRAVERSAL — `includes/class-geolocation.php:709` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $edition)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-geolocation.php
+++ b/includes/class-geolocation.php
@@ -709 +709 @@
+// FIX: sanitize_file_name( basename( $staged ) ) + base-dir containment check
 @unlink( $staged ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink
```

---

```
======================================
Round Summary

Target:          faz-cookie-manager
Version:         1.24.0
Finding:         path_traversal via copy
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      if ( ! copy( $entry->getPathname(), $staged ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
