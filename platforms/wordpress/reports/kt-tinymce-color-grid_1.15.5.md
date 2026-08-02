# Vulnerability Scan Report — `kt-tinymce-color-grid` v1.15.5

- Generated: 2026-08-02 09:02:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bbd282f015e177c6648059f34e16a0a819d1a5b5bcdee76547f72058f8a169af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `index.php:1583` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1583 +1583 @@
+                // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
                 $payload = file_get_contents($file['tmp_name']);
```

### 🟡 XSS — `index.php:2420` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -2420 +2420 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 print "
```

### ⚪ RCE — `index.php:1891` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1891 +1891 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $payload ) + allowlist
             $payload = call_user_func(array($this, "export_$fn"));
```

### ⚪ XSS — `index.php:1903` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1903 +1903 @@
+            // FIX: esc_html( $payload )   /* or esc_attr / wp_kses_post depending on context */
             print $payload;
```

---

```
======================================
Round Summary

Target:          kt-tinymce-color-grid
Version:         1.15.5
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $payload = file_get_contents($file['tmp_name']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
