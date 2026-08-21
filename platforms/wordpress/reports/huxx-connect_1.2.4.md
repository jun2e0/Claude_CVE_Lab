# Vulnerability Scan Report — `huxx-connect` v1.2.4

- Generated: 2026-08-21 02:11:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `346c06a3aec9b17882437043016db88fca37de369acb406e37f0fe0d8b000dea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/Admin/Rest/ImportExportController.php:194` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/Admin/Rest/ImportExportController.php
+++ b/src/Admin/Rest/ImportExportController.php
@@ -194 +194 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = $this->include_keys( $params );
```

### ⚪ LFI — `src/Admin/Rest/ImportExportController.php:869` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Rest/ImportExportController.php
+++ b/src/Admin/Rest/ImportExportController.php
@@ -869 +869 @@
+		// FIX: use an allowlist; validate_file($params['include']) and restrict to a known base dir
 		if ( ! isset( $params['include'] ) || ! is_array( $params['include'] ) ) {
```

### ⚪ LFI — `src/Admin/Rest/ImportExportController.php:874` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Rest/ImportExportController.php
+++ b/src/Admin/Rest/ImportExportController.php
@@ -874 +874 @@
+		// FIX: use an allowlist; validate_file($params['include']) and restrict to a known base dir
 		foreach ( $params['include'] as $raw ) {
```

---

```
======================================
Round Summary

Target:          huxx-connect
Version:         1.2.4
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $include = $this->include_keys( $params );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
