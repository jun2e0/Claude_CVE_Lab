# Vulnerability Scan Report — `show-posts` v2.0.5

- Generated: 2026-07-27 00:27:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3efe3bda12bf72ba414daab4e75df1462c8ec711b5c53104dbc5cb9010e9a27b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/atw-admin-lib.php:154` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/atw-admin-lib.php
+++ b/includes/atw-admin-lib.php
@@ -154 +154 @@
+        // FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
         $contents = file_get_contents($filename);
```

### 🟢 DESERIALIZE — `includes/atw-admin-lib.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $contents)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/atw-admin-lib.php
+++ b/includes/atw-admin-lib.php
@@ -173 +173 @@
+// FIX: json_decode($restore) OR unserialize($restore, ['allowed_classes' => false])
 $restore = unserialize($contents);
```

## Cross-verified false positives

### ⚫ XSS — `includes/atw-admin-lib.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/atw-admin-lib.php
+++ b/includes/atw-admin-lib.php
@@ -103 +103 @@
+    // FIX: esc_html( $filename )   /* or esc_attr / wp_kses_post depending on context */
     echo ' ' . esc_html($filename) . "<br /><br />\n";
```

---

```
======================================
Round Summary

Target:          show-posts
Version:         2.0.5
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $contents = file_get_contents($filename);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
