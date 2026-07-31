# Vulnerability Scan Report — `query-monitor` v4.0.7

- Generated: 2026-07-31 02:14:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dc13f0826f8ddc21887223845e0e06c18ec1518316f19223fb02ca49508a5cfa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ RCE — `collectors/environment.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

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
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
