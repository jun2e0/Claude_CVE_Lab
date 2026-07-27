# Vulnerability Scan Report — `broken-link-notifier` v1.3.8

- Generated: 2026-07-27 06:59:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a437a38b8a02aa3c0c00969f3ceb6ae3b7dd390aa1bc50b34caa447c041911c6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/api.php:215` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api.php
+++ b/includes/api.php
@@ -215 +215 @@
+        // FIX: strip CR/LF and sanitize before header( $response )
         $response->header( 'X-Total-Pages', (int) ceil( $total / $per_page ) );
```

### 🟠 HEADER_INJECTION — `includes/api.php:216` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api.php
+++ b/includes/api.php
@@ -216 +216 @@
+        // FIX: strip CR/LF and sanitize before header( $response )
         $response->header( 'X-Page', $page );
```

---

```
======================================
Round Summary

Target:          broken-link-notifier
Version:         1.3.8
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response->header( 'X-Total-Pages', (int) ceil( $total / $per_page ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
