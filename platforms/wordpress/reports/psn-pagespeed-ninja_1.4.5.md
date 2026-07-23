# Vulnerability Scan Report — `psn-pagespeed-ninja` v1.4.5

- Generated: 2026-07-23 05:13:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b6fbae6a8a716dd61281a26496022acc345d0288c4762bafffe6d35c8bbcb89f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-pagespeedninja-activator.php:356` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $staticdir)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-pagespeedninja-activator.php
+++ b/includes/class-pagespeedninja-activator.php
@@ -356 +356 @@
+// FIX: esc_html( $testFile )   /* or esc_attr / wp_kses_post depending on context */
 @file_put_contents($testFile, '<?php echo "1";', LOCK_EX);
```

### 🟢 PATH_TRAVERSAL — `includes/class-pagespeedninja-activator.php:356` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $staticdir)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-pagespeedninja-activator.php
+++ b/includes/class-pagespeedninja-activator.php
@@ -356 +356 @@
+// FIX: sanitize_file_name( basename( $testFile ) ) + base-dir containment check
 @file_put_contents($testFile, '<?php echo "1";', LOCK_EX);
```

### 🟢 XSS — `includes/class-pagespeedninja-errorlogging.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/class-pagespeedninja-errorlogging.php
+++ b/includes/class-pagespeedninja-errorlogging.php
@@ -55 +55 @@
+// FIX: esc_html( $header[] )   /* or esc_attr / wp_kses_post depending on context */
 $header[] = '<?php die(); __halt_compiler();';
```

### 🟢 PATH_TRAVERSAL — `includes/class-pagespeedninja-errorlogging.php:78` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-pagespeedninja-errorlogging.php
+++ b/includes/class-pagespeedninja-errorlogging.php
@@ -78 +78 @@
+// FIX: sanitize_file_name( basename( $error_log ) ) + base-dir containment check
 file_put_contents(self::$error_log, implode(PHP_EOL, $header) . PHP_EOL, FILE_APPEND | LOCK_EX);
```

---

```
======================================
Round Summary

Target:          psn-pagespeed-ninja
Version:         1.4.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      @file_put_contents($testFile, '<?php echo "1";', LOCK_EX);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
