# Vulnerability Scan Report — `cachify` v2.4.2

- Generated: 2026-08-06 04:41:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf6df81968d02520a7dc16eaf39edbeb604034fa4a21b4d9bb5ba9b8da491c96`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `inc/class-cachify.php:1842` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/class-cachify.php
+++ b/inc/class-cachify.php
@@ -1842 +1842 @@
+// FIX: use an allowlist; validate_file($cachify_tabs[ $current_tab ]) and restrict to a known base dir
 include $cachify_tabs[ $current_tab ]['page'];
```

### ⚪ RCE — `inc/class-cachify.php:1221` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-cachify.php
+++ b/inc/class-cachify.php
@@ -1221 +1221 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $method ) + allowlist
 		call_user_func( array( self::$method, 'delete_item' ), $hash, $url );
```

---

```
======================================
Round Summary

Target:          cachify
Version:         2.4.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      include $cachify_tabs[ $current_tab ]['page'];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
