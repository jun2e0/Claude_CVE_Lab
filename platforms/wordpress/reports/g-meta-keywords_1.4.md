# Vulnerability Scan Report — `g-meta-keywords` v1.4

- Generated: 2026-08-03 06:47:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `44fc61f00e90bff0cce627586fe98383c6c1241fe820a7c3922124928e555b89`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 XSS — `gmk_functions.php:12` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/gmk_functions.php
+++ b/gmk_functions.php
@@ -12 +12 @@
+// FIX: esc_html( $postMetaKeywords )   /* or esc_attr / wp_kses_post depending on context */
 <input name="gmk_field" id="gmk_field" type="text" value="<?= $postMetaKeywords ?>">
```

### 🟢 XSS — `index.php:22` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -22 +22 @@
+// FIX: esc_html( $postMetaKeywords )   /* or esc_attr / wp_kses_post depending on context */
 <meta name="keywords" content="<?= $postMetaKeywords ?>">
```

---

```
======================================
Round Summary

Target:          g-meta-keywords
Version:         1.4
Finding:         xss via short_echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <input name="gmk_field" id="gmk_field" type="text" value="<?= $postMetaKeywords 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
