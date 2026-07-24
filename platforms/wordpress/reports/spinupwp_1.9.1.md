# Vulnerability Scan Report — `spinupwp` v1.9.1

- Generated: 2026-07-24 01:55:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `047fb18acf42b8781d0a32aded2cd92beac2b1f2a4c69e8d5aa48493a4a22707`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/MagicLogin.php:91` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/MagicLogin.php
+++ b/src/MagicLogin.php
@@ -91 +91 @@
+		// FIX: use an allowlist; validate_file($secret) and restrict to a known base dir
 		$secret = file_get_contents( $secret_path );
```

---

```
======================================
Round Summary

Target:          spinupwp
Version:         1.9.1
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $secret = file_get_contents( $secret_path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
