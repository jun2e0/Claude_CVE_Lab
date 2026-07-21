# Vulnerability Scan Report — `wpsso` v22.4.0

- Generated: 2026-07-20 15:20:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6afedcf090b88c390c07965569058d2b4d3890f1c4255e915f9fe94a311e88e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/admin.php:2073` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/admin.php
+++ b/lib/admin.php
@@ -2073 +2073 @@
+			// FIX: use an allowlist; validate_file($gzdata) and restrict to a known base dir
 			$gzdata = file_get_contents( $_FILES[ 'file' ][ 'tmp_name' ] );
```

### 🟠 PATH_TRAVERSAL — `lib/admin.php:2075` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/admin.php
+++ b/lib/admin.php
@@ -2075 +2075 @@
+			// FIX: sanitize_file_name( basename( $_FILES[ 'file' ] ) ) + base-dir containment check
 			@unlink( $_FILES[ 'file' ][ 'tmp_name' ] );
```

### ⚪ XSS — `lib/admin.php:2028` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/admin.php
+++ b/lib/admin.php
@@ -2028 +2028 @@
+			// FIX: esc_html( $gzdata )   /* or esc_attr / wp_kses_post depending on context */
 			echo $gzdata;
```

---

```
======================================
Round Summary

Target:          wpsso
Version:         22.4.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $gzdata = file_get_contents( $_FILES[ 'file' ][ 'tmp_name' ] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
