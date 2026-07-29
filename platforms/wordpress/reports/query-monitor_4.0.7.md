# Vulnerability Scan Report — `query-monitor` v4.0.7

- Generated: 2026-07-29 03:15:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dc13f0826f8ddc21887223845e0e06c18ec1518316f19223fb02ca49508a5cfa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `collectors/environment.php:301` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/collectors/environment.php
+++ b/collectors/environment.php
@@ -301 +301 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $php_u ) + allowlist
 			$php_u = exec( 'whoami' ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          query-monitor
Version:         4.0.7
Finding:         rce via exec
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $php_u = exec( 'whoami' ); // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
