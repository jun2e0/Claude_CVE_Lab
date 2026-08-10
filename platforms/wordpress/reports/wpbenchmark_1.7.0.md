# Vulnerability Scan Report — `wpbenchmark` v1.7.0

- Generated: 2026-08-10 03:58:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0f72331c24eefca220708f3ff319457102d59ab94cb0f4ece944fe7e66f82ba0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `wp-benchmark-io.php:897` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-benchmark-io.php
+++ b/wp-benchmark-io.php
@@ -897 +897 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 print("<h1><small><i>Greetings Wizard!</i> Welcome to the</small><br>Wordpress hosting Benchmarking Tool</h1><hr>
```

### 🔵 XSS — `wp-benchmark-io.php:1412` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-benchmark-io.php
+++ b/wp-benchmark-io.php
@@ -1412 +1412 @@
+					// FIX: esc_html( $report_exception )   /* or esc_attr / wp_kses_post depending on context */
 					$report_exception = array("a"=>"report_exception", "exception_message"=>$dsc, "running_benchmark"=>print_r($running_benchmark,true), "wp_post_data"=>print_r($_POST,true));
```

---

```
======================================
Round Summary

Target:          wpbenchmark
Version:         1.7.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      print("<h1><small><i>Greetings Wizard!</i> Welcome to the</small><br>Wordpress h
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
