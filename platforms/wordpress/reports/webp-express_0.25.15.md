# Vulnerability Scan Report — `webp-express` v0.25.15

- Generated: 2026-07-31 07:24:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `04f761cf421f2895bf2ec00a743deb30412229a1e9b7f0b546defbd9662a0ef5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `lib/options/options/conversion-options/converter-options/wpc.php:84` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/options/options/conversion-options/converter-options/wpc.php
+++ b/lib/options/options/conversion-options/converter-options/wpc.php
@@ -84 +84 @@
+// FIX: esc_html( $_SERVER['SERVER_ADDR'] )   /* or esc_attr / wp_kses_post depending on context */
 <b>Psst. The IP of your website is: <?php echo $_SERVER['SERVER_ADDR']; ?>.</b>
```

### 🟢 PATH_TRAVERSAL — `lib/classes/ConvertHelperIndependent.php:587` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $source)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/classes/ConvertHelperIndependent.php
+++ b/lib/classes/ConvertHelperIndependent.php
@@ -587 +587 @@
+// FIX: sanitize_file_name( basename( $logFile ) ) + base-dir containment check
 file_put_contents($logFile, $text);
```

---

```
======================================
Round Summary

Target:          webp-express
Version:         0.25.15
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <b>Psst. The IP of your website is: <?php echo $_SERVER['SERVER_ADDR']; ?>.</b>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
