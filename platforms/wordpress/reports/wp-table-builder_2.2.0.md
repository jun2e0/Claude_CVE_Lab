# Vulnerability Scan Report — `wp-table-builder` v2.2.0

- Generated: 2026-07-30 10:20:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9bcffa30808b232cb036b047d7e7acf77994668fd16335dff90a488de2ae8276`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/Admin/Api/Export.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $file_extension)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Api/Export.php
+++ b/inc/Admin/Api/Export.php
@@ -76 +76 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟢 HEADER_INJECTION — `inc/Admin/Api/Export.php:151` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $filename)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Api/Export.php
+++ b/inc/Admin/Api/Export.php
@@ -151 +151 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header('Content-Disposition: attachment; filename="' . esc_attr($filename) . '"');
```

### 🟢 OPTIONS_WRITE — `inc/Admin/Api/SettingsApi.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Api/SettingsApi.php
+++ b/inc/Admin/Api/SettingsApi.php
@@ -99 +99 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_NAME, $new_settings);
```

---

```
======================================
Round Summary

Target:          wp-table-builder
Version:         2.2.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo $content;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
