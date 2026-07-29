# Vulnerability Scan Report — `a2-optimized-wp` v3.0.13

- Generated: 2026-07-29 11:54:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `46cf1b18aaff4143719bf229df66355beda4f950f019217fe96a259a63d58c14`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `core/A2_Optimized_CacheDisk.php:283` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dir)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/core/A2_Optimized_CacheDisk.php
+++ b/core/A2_Optimized_CacheDisk.php
@@ -283 +283 @@
+// FIX: sanitize_file_name( basename( $dir_object ) ) + base-dir containment check
 unlink( $dir_object );
```

### 🟢 PATH_TRAVERSAL — `core/A2_Optimized_CacheDisk.php:721` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dir)]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/core/A2_Optimized_CacheDisk.php
+++ b/core/A2_Optimized_CacheDisk.php
@@ -721 +721 @@
+// FIX: sanitize_file_name( basename( $dir_objects ) ) + base-dir containment check
 $dir_objects = scandir( $dir );
```

---

```
======================================
Round Summary

Target:          a2-optimized-wp
Version:         3.0.13
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      unlink( $dir_object );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
