# Vulnerability Scan Report — `kirki` v6.1.1

- Generated: 2026-07-23 01:37:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c6e02010ad81f0a3abcffa9678ceebf154f0518ecc5574275235608cb17bea08`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `includes/ExportImport/TemplateImport.php:596` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/ExportImport/TemplateImport.php
+++ b/includes/ExportImport/TemplateImport.php
@@ -596 +596 @@
+// FIX: json_decode($kirki_data) OR unserialize($kirki_data, ['allowed_classes' => false])
 $kirki_data = maybe_unserialize( $kirki_data );
```

### 🟢 SSRF — `includes/HelperFunctions.php:3248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/HelperFunctions.php
+++ b/includes/HelperFunctions.php
@@ -3248 +3248 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, $args);
```

### 🟢 LFI — `includes/HelperFunctions.php:4199` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_path)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/HelperFunctions.php
+++ b/includes/HelperFunctions.php
@@ -4199 +4199 @@
+// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 $file_contents = @file_get_contents($file_path);
```

### ⚪ PATH_TRAVERSAL — `includes/Ajax/Media.php:199` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Media.php
+++ b/includes/Ajax/Media.php
@@ -199 +199 @@
+			// FIX: sanitize_file_name( basename( $webp_image_path ) ) + base-dir containment check
 			copy( $webp_image_path, $file['tmp_name'] );
```

### ⚪ LFI — `libraries/framework/Http/Concerns/InteractsWithFiles.php:121` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/libraries/framework/Http/Concerns/InteractsWithFiles.php
+++ b/libraries/framework/Http/Concerns/InteractsWithFiles.php
@@ -121 +121 @@
+        // FIX: use an allowlist; validate_file($files) and restrict to a known base dir
         if (!\is_array($files = $this->file($key))) {
```

---

```
======================================
Round Summary

Target:          kirki
Version:         6.1.1
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $kirki_data = maybe_unserialize( $kirki_data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
