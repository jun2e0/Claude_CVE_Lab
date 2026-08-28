# Vulnerability Scan Report — `edge-images` v5.5.7

- Generated: 2026-08-28 01:28:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `44c22ab6ae725d0be048cb9a5936ecc453cb2d42fa7e2dadbe6901ba5aff8377`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 7 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `classes/class-admin-page.php:342` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-admin-page.php
+++ b/classes/class-admin-page.php
@@ -342 +342 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option, $value );
```

### 🟢 OPTIONS_WRITE — `classes/class-admin-page.php:351` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-admin-page.php
+++ b/classes/class-admin-page.php
@@ -351 +351 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option_name, $value );
```

### 🟢 HEADER_INJECTION — `classes/edge-providers/class-native.php:480` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/edge-providers/class-native.php
+++ b/classes/edge-providers/class-native.php
@@ -480 +480 @@
+// FIX: strip CR/LF and sanitize before header( $mime_type )
 header('Content-Type: ' . $mime_type);
```

### 🟢 LFI — `classes/edge-providers/class-native.php:485` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/classes/edge-providers/class-native.php
+++ b/classes/edge-providers/class-native.php
@@ -485 +485 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile($file_path);
```

### 🟢 HEADER_INJECTION — `classes/edge-providers/class-native.php:535` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/edge-providers/class-native.php
+++ b/classes/edge-providers/class-native.php
@@ -535 +535 @@
+// FIX: strip CR/LF and sanitize before header( $mime_type )
 header('Content-Type: ' . $mime_type);
```

### 🟢 LFI — `classes/edge-providers/class-native.php:540` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/classes/edge-providers/class-native.php
+++ b/classes/edge-providers/class-native.php
@@ -540 +540 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile($file_path);
```

### 🟢 HEADER_INJECTION — `classes/edge-providers/class-native.php:560` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/edge-providers/class-native.php
+++ b/classes/edge-providers/class-native.php
@@ -560 +560 @@
+// FIX: strip CR/LF and sanitize before header( $mime_type )
 header('Content-Type: ' . $mime_type);
```

---

```
======================================
Round Summary

Target:          edge-images
Version:         5.5.7
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      update_option( $option, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
