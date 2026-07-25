# Vulnerability Scan Report — `nelio-ab-testing` v8.5.0

- Generated: 2026-07-25 10:04:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `818a43911c6952ca5adb6d1b0484678476e6114819df0ba565eeb60df9ee1ad2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/utils/functions/cookie-testing.php:75` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/utils/functions/cookie-testing.php
+++ b/includes/utils/functions/cookie-testing.php
@@ -75 +75 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $exclude_bots ) + allowlist
 		? fn() => true === call_user_func( $exclude_bots, $user_agent )
```

### 🟢 SSRF — `includes/rest/class-nelio-ab-testing-proxy-rest-controller.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-nelio-ab-testing-proxy-rest-controller.php
+++ b/includes/rest/class-nelio-ab-testing-proxy-rest-controller.php
@@ -71 +71 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

---

```
======================================
Round Summary

Target:          nelio-ab-testing
Version:         8.5.0
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      ? fn() => true === call_user_func( $exclude_bots, $user_agent )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
