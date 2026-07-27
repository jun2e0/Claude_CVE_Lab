# Vulnerability Scan Report — `jc-importer` v2.14.22

- Generated: 2026-07-27 06:46:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4107667dd9f83611449888ac0160f043267d81d34fb9d95c36c3838b8a4031d8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `class/Common/Rest/RestManager.php:1592` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -1592 +1592 @@
+        // FIX: strip CR/LF and sanitize before header( $exporter_id )
         header('Content-disposition: attachment; filename="ImportWP-exporter-' . $exporter_id . '-' . date('Y-m-d') . '.json"');
```

### 🟠 LFI — `class/Common/Rest/RestManager.php:1610` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -1610 +1610 @@
+        // FIX: use an allowlist; validate_file($json_contents) and restrict to a known base dir
         $json_contents = file_get_contents($upload['dest']);
```

### 🟠 PATH_TRAVERSAL — `class/Common/Rest/RestManager.php:1611` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -1611 +1611 @@
+        // FIX: sanitize_file_name( basename( $upload['dest'] ) ) + base-dir containment check
         @unlink($upload['dest']);
```

### 🟠 LFI — `class/Common/Rest/RestManager.php:1704` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -1704 +1704 @@
+        // FIX: use an allowlist; validate_file($json_contents) and restrict to a known base dir
         $json_contents = file_get_contents($upload['dest']);
```

### 🟠 PATH_TRAVERSAL — `class/Common/Rest/RestManager.php:1705` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -1705 +1705 @@
+        // FIX: sanitize_file_name( basename( $upload['dest'] ) ) + base-dir containment check
         @unlink($upload['dest']);
```

### 🟡 LFI — `class/Common/Exporter/ExporterManager.php:53` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/Common/Exporter/ExporterManager.php
+++ b/class/Common/Exporter/ExporterManager.php
@@ -53 +53 @@
+// FIX: use an allowlist; validate_file($download_data['path']) and restrict to a known base dir
 readfile($download_data['path']);
```

### 🟡 SQLI — `class/Common/Rest/RestManager.php:1525` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -1525 +1525 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results("SELECT post_title, post_content from {$wpdb->posts} WHERE post_type='" . IWP_POST_TYPE . "' AND ID IN (" . $sql_ids . ")", ARRAY_A);
```

### 🟢 LFI — `class/Common/Rest/RestManager.php:788` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -788 +788 @@
+// FIX: use an allowlist; validate_file($create['type']) and restrict to a known base dir
 'type' => isset($create['type']) && in_array($create['type'], ['include', 'exclude'], true) ? $create['type'] : null,
```

### 🟢 LFI — `class/Common/Rest/RestManager.php:798` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -798 +798 @@
+// FIX: use an allowlist; validate_file($update['type']) and restrict to a known base dir
 'type' => isset($update['type']) && in_array($update['type'], ['include', 'exclude'], true) ? $update['type'] : null,
```

## Cross-verified false positives

### ⚫ SQLI — `class/Common/Rest/RestManager.php:1581` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/Common/Rest/RestManager.php
+++ b/class/Common/Rest/RestManager.php
@@ -1581 +1581 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
         $result = $wpdb->get_row("SELECT post_title, post_content from {$wpdb->posts} WHERE post_type='" . EWP_POST_TYPE . "' AND ID=" . intval($exporter_id), ARRAY_A);
```

---

```
======================================
Round Summary

Target:          jc-importer
Version:         2.14.22
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      header('Content-disposition: attachment; filename="ImportWP-exporter-' . $export
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
