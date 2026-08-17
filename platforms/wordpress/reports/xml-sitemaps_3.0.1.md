# Vulnerability Scan Report — `xml-sitemaps` v3.0.1

- Generated: 2026-08-17 06:25:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `51cccb5ffd55954fbe7f745726fdbded08f564e142e461109f1d039dafeb92b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `xml-sitemaps.php:570` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dir)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/xml-sitemaps.php
+++ b/xml-sitemaps.php
@@ -570 +570 @@
+			// FIX: sanitize_file_name( basename( $dir ) ) + base-dir containment check
 			return unlink( $dir );
```

### 🟠 FILE_DELETE — `xml-sitemaps.php:570` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [interprocedural (param $dir)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/xml-sitemaps.php
+++ b/xml-sitemaps.php
@@ -570 +570 @@
+			// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 			return unlink( $dir );
```

### 🟠 FILE_DELETE — `xml-sitemaps.php:573` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `rmdir`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches rmdir with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [interprocedural (param $dir)]: taint reaches rmdir

**Suggested fix (diff):**

```diff
--- a/xml-sitemaps.php
+++ b/xml-sitemaps.php
@@ -573 +573 @@
+		// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 		return xml_sitemaps::clean( $dir ) && @rmdir( $dir );
```

### 🟢 PATH_TRAVERSAL — `xml-sitemaps-utils.php:868` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/xml-sitemaps-utils.php
+++ b/xml-sitemaps-utils.php
@@ -868 +868 @@
+// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 rename( $this->file, $file );
```

### 🟢 PATH_TRAVERSAL — `xml-sitemaps-utils.php:874` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/xml-sitemaps-utils.php
+++ b/xml-sitemaps-utils.php
@@ -874 +874 @@
+// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 rename( $this->file . '.gz', $file . '.gz' );
```

### 🔶 FILE_UPLOAD — `xml-sitemaps-utils.php:829` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in close (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          xml-sitemaps
Version:         3.0.1
Finding:         path_traversal via unlink
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      return unlink( $dir );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
