# Vulnerability Scan Report — `dynamic-qr-code` v1.0.1

- Generated: 2026-07-20 16:33:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10ecc64e0bbd0aded263135bca5f853bd3c0329b26ceaea03f8087234454e87c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `sos/wp/data/wptable.php:295` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $filters)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/sos/wp/data/wptable.php
+++ b/sos/wp/data/wptable.php
@@ -295 +295 @@
+// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 sosidee_log( "WpTable.count() :: querySelect() did not return the field {$field}: " . print_r($results, true) );
```

### 🟢 XSS — `sos/wp/functions.php:208` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/sos/wp/functions.php
+++ b/sos/wp/functions.php
@@ -208 +208 @@
+// FIX: esc_html( $plug )   /* or esc_attr / wp_kses_post depending on context */
 error_log( "[$plug] $context" . print_r( $log, true ) );
```

---

```
======================================
Round Summary

Target:          dynamic-qr-code
Version:         1.0.1
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      sosidee_log( "WpTable.count() :: querySelect() did not return the field {$field}
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
