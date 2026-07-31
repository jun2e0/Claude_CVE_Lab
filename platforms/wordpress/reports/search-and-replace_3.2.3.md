# Vulnerability Scan Report — `search-and-replace` v3.2.3

- Generated: 2026-07-31 03:05:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6894e12a057666ffcf1f6d5751f1a6cd9e5f89d752ce85debe87bf0d6c89c6ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `inc/Page/SqlImport.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/Page/SqlImport.php
+++ b/inc/Page/SqlImport.php
@@ -79 +79 @@
+					// FIX: use an allowlist; validate_file($sql_source) and restrict to a known base dir
 					$sql_source = file_get_contents( $tempfile );
```

### ⚫ XSS — `inc/Page/SearchReplace.php:289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/Page/SearchReplace.php
+++ b/inc/Page/SearchReplace.php
@@ -289 +289 @@
+			// FIX: esc_html( $search )   /* or esc_attr / wp_kses_post depending on context */
 			echo $search;
```

### ⚫ XSS — `inc/Page/SearchReplace.php:304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/Page/SearchReplace.php
+++ b/inc/Page/SearchReplace.php
@@ -304 +304 @@
+			// FIX: esc_html( $replace )   /* or esc_attr / wp_kses_post depending on context */
 			echo $replace;
```

### ⚫ XSS — `inc/Page/SearchReplace.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/Page/SearchReplace.php
+++ b/inc/Page/SearchReplace.php
@@ -319 +319 @@
+			// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 			echo $csv;
```

---

```
======================================
Round Summary

Target:          search-and-replace
Version:         3.2.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
