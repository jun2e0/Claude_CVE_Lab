# Vulnerability Scan Report — `woocommerce-image-zoom` v3.0.1

- Generated: 2026-07-25 06:19:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6fe37aed24495929cfdfb914fa910fadf9cd112e29fc7293f6457b307d1bb936`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/admin/class-wc-gallery-import-export.php:522` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wc-gallery-import-export.php
+++ b/includes/admin/class-wc-gallery-import-export.php
@@ -522 +522 @@
+// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 $raw = file_get_contents( $tmp_path );
```

---

```
======================================
Round Summary

Target:          woocommerce-image-zoom
Version:         3.0.1
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $raw = file_get_contents( $tmp_path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
