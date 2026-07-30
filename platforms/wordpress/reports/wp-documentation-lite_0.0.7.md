# Vulnerability Scan Report — `wp-documentation-lite` v0.0.7

- Generated: 2026-07-30 01:32:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `49173c541d87f989a9cca768f9bd0f93ad5ca47bf7edbf200995de4db9612744`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/wp-documentation-core-functions.php:17` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/includes/wp-documentation-core-functions.php
+++ b/includes/wp-documentation-core-functions.php
@@ -17 +17 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 extract( $args );
```

### 🟢 LFI — `includes/wp-documentation-core-functions.php:32` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/wp-documentation-core-functions.php
+++ b/includes/wp-documentation-core-functions.php
@@ -32 +32 @@
+// FIX: use an allowlist; validate_file($located) and restrict to a known base dir
 include( $located );
```

### 🟢 XSS — `includes/wp-documentation-template-functions.php:132` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/wp-documentation-template-functions.php
+++ b/includes/wp-documentation-template-functions.php
@@ -132 +132 @@
+// FIX: esc_html( $callback )   /* or esc_attr / wp_kses_post depending on context */
 echo $callback->frontend_toc( $list_serialized, '', $document_settings, $listClass );
```

---

```
======================================
Round Summary

Target:          wp-documentation-lite
Version:         0.0.7
Finding:         rce via extract
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      extract( $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
