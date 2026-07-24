# Vulnerability Scan Report — `media-file-renamer` v6.2.8

- Generated: 2026-07-24 01:55:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6416808dc0fefbad6b23f7689edf4a36702b5e8a7558a4dbc3b8e96b14d1f879`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `classes/rest.php:522` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/classes/rest.php
+++ b/classes/rest.php
@@ -522 +522 @@
+// FIX: sanitize_file_name( basename( $res ) ) + base-dir containment check
 $res = $this->core->engine->rename( $mediaId, $filename, false, $renameMethod );
```

### ⚪ PATH_TRAVERSAL — `classes/core.php:601` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/core.php
+++ b/classes/core.php
@@ -601 +601 @@
+					// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 					$this->engine->rename( $post->ID, $new_filename, false, 'on_upload' );
```

---

```
======================================
Round Summary

Target:          media-file-renamer
Version:         6.2.8
Finding:         path_traversal via rename
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $res = $this->core->engine->rename( $mediaId, $filename, false, $renameMethod );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
