# Vulnerability Scan Report — `download-monitor-migrate-download-counts` v1.0.2

- Generated: 2026-08-23 01:37:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83d213a38c4bde10b415c25b1825922cefc9b8b969b4c11432bcc4f199774d3e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `dlm-migrate-download-counts.php:347` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/dlm-migrate-download-counts.php
+++ b/dlm-migrate-download-counts.php
@@ -347 +347 @@
+		// FIX: use an allowlist; validate_file($rows) and restrict to a known base dir
 		$rows    = array_map( 'str_getcsv', file( $tmpName ) );
```

---

```
======================================
Round Summary

Target:          download-monitor-migrate-download-counts
Version:         1.0.2
Finding:         lfi via file
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $rows    = array_map( 'str_getcsv', file( $tmpName ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
