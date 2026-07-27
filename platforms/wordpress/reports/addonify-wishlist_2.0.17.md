# Vulnerability Scan Report — `addonify-wishlist` v2.0.17

- Generated: 2026-07-27 06:16:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c41fd973fd956e13a99f24d1b151685b1c837c522dec8a719b659370671c2847`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-addonify-wishlist-rest-api.php:312` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-addonify-wishlist-rest-api.php
+++ b/includes/class-addonify-wishlist-rest-api.php
@@ -312 +312 @@
+			// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 			$file_contents = file_get_contents( $_FILES['addonify_wishlist_import_file']['tmp_name'] ); //phpcs:ignore
```

---

```
======================================
Round Summary

Target:          addonify-wishlist
Version:         2.0.17
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $file_contents = file_get_contents( $_FILES['addonify_wishlist_import_file']['tm
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
