# Vulnerability Scan Report — `feedwordpress` v2026.0517

- Generated: 2026-07-23 05:13:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd89c5bc5a766e4902f2682e5aa96f598dcbf08b18eb42111c3bce6fcbaf9561`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `feedwordpresssyndicationpage.class.php:418` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/feedwordpresssyndicationpage.class.php
+++ b/feedwordpresssyndicationpage.class.php
@@ -418 +418 @@
+			// FIX: use an allowlist; validate_file($localData) and restrict to a known base dir
 			$localData = file_get_contents( $_FILES['opml_upload']['tmp_name'] );
```

---

```
======================================
Round Summary

Target:          feedwordpress
Version:         2026.0517
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $localData = file_get_contents( $_FILES['opml_upload']['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
