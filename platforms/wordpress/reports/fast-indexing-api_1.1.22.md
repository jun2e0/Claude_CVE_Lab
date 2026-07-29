# Vulnerability Scan Report — `fast-indexing-api` v1.1.22

- Generated: 2026-07-29 10:17:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `341faff9451848abca942e899e73dde01b7f742847094f7d9a0f4eb1f220bdff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-instant-indexing.php:843` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-instant-indexing.php
+++ b/includes/class-instant-indexing.php
@@ -843 +843 @@
+			// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 			$json = file_get_contents( $_FILES['json_file']['tmp_name'] ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          fast-indexing-api
Version:         1.1.22
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $json = file_get_contents( $_FILES['json_file']['tmp_name'] ); // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
