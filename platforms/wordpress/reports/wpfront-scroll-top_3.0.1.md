# Vulnerability Scan Report — `wpfront-scroll-top` v3.0.1

- Generated: 2026-07-29 03:15:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc799e17ad753d323d659b2ac838a94332bd60395487fb5fcdcf2252dd5eb1be`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/settings/class-settings-view-model.php:403` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-settings-view-model.php
+++ b/includes/settings/class-settings-view-model.php
@@ -403 +403 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( $stream ); //phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          wpfront-scroll-top
Version:         3.0.1
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $data = file_get_contents( $stream ); //phpcs:ignore WordPress.WP.AlternativeFun
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
