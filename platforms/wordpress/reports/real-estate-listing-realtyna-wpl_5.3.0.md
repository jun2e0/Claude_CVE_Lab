# Vulnerability Scan Report — `real-estate-listing-realtyna-wpl` v5.3.0

- Generated: 2026-07-25 03:02:53Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `eb8493ba05d24e6ef1e0a79bc5c3dd39a16a50f80cd2addf75c5e31b6638be54`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `assets/packages/ajax_uploader/UploadHandler.php:857` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/assets/packages/ajax_uploader/UploadHandler.php
+++ b/assets/packages/ajax_uploader/UploadHandler.php
@@ -857 +857 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 $this->header('Location: '.sprintf($redirect, rawurlencode($json)));
```

### 🟢 HEADER_INJECTION — `assets/packages/ajax_uploader/UploadHandler.php:857` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/assets/packages/ajax_uploader/UploadHandler.php
+++ b/assets/packages/ajax_uploader/UploadHandler.php
@@ -857 +857 @@
+// FIX: strip CR/LF and sanitize before header( $this )
 $this->header('Location: '.sprintf($redirect, rawurlencode($json)));
```

## Cross-verified false positives

### ⚫ LFI — `assets/packages/ajax_uploader/UploadHandler.php:794` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/assets/packages/ajax_uploader/UploadHandler.php
+++ b/assets/packages/ajax_uploader/UploadHandler.php
@@ -794 +794 @@
+                    // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
                     fopen('php://input', 'r'),
```

---

```
======================================
Round Summary

Target:          real-estate-listing-realtyna-wpl
Version:         5.3.0
Finding:         open_redirect via header_location
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $this->header('Location: '.sprintf($redirect, rawurlencode($json)));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
