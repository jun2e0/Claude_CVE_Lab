# Vulnerability Scan Report — `easy-mcp-ai` v1.7.10

- Generated: 2026-07-24 06:39:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `da075adc911df3e71d1482b5e3682944b04ab7c66fa7b5556b939e062aa1e6c2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `includes/oauth/class-authorization-endpoint.php:584` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $params)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/oauth/class-authorization-endpoint.php
+++ b/includes/oauth/class-authorization-endpoint.php
@@ -584 +584 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', $redirect );
```

### 🟢 HEADER_INJECTION — `includes/oauth/class-authorization-endpoint.php:584` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $params)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/oauth/class-authorization-endpoint.php
+++ b/includes/oauth/class-authorization-endpoint.php
@@ -584 +584 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', $redirect );
```

---

```
======================================
Round Summary

Target:          easy-mcp-ai
Version:         1.7.10
Finding:         open_redirect via header_location
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response->header( 'Location', $redirect );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
