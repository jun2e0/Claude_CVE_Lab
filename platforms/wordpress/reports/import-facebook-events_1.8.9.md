# Vulnerability Scan Report — `import-facebook-events` v1.8.9

- Generated: 2026-07-24 18:27:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b7b328b5e6ceb24a1849efcc674c1ee4f249fca9023f5c9df8979285c9506d19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-import-facebook-events-manage-import.php:255` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-import-facebook-events-manage-import.php
+++ b/includes/class-import-facebook-events-manage-import.php
@@ -255 +255 @@
+			// FIX: use an allowlist; validate_file($ics_content) and restrict to a known base dir
 			$ics_content =  file_get_contents( $_FILES['ics_file']['tmp_name'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
```

---

```
======================================
Round Summary

Target:          import-facebook-events
Version:         1.8.9
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $ics_content =  file_get_contents( $_FILES['ics_file']['tmp_name'] ); // phpcs:i
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
