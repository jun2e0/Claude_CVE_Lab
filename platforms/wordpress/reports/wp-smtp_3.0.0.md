# Vulnerability Scan Report — `wp-smtp` v3.0.0

- Generated: 2026-07-30 01:25:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6c959bb7c1639a97a3798c3a729562cc1b63f2e8f23690cba81703ceb9e63651`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `src/Mail/Admin/REST/Logs.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Mail/Admin/REST/Logs.php
+++ b/src/Mail/Admin/REST/Logs.php
@@ -143 +143 @@
+// FIX: esc_html( $csv_content )   /* or esc_attr / wp_kses_post depending on context */
 echo $csv_content; // phpcs:ignore StellarWP.XSS.EscapeOutput.OutputNotEscaped, WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ HEADER_INJECTION — `src/Mail/Helper/Rest.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $count)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/Mail/Helper/Rest.php
+++ b/src/Mail/Helper/Rest.php
@@ -37 +37 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', $count );
```

---

```
======================================
Round Summary

Target:          wp-smtp
Version:         3.0.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
