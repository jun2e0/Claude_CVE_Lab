# Vulnerability Scan Report — `shortcode-variables` v5.1.7

- Generated: 2026-07-25 01:46:55Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `4cc1135c80491001d5466bdb6ca2c771ed24372e10787fe697dbe97b01e5a72c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/functions.php:609` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $attachment_id/$dry_run)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -609 +609 @@
+// FIX: use an allowlist; validate_file($csv) and restrict to a known base dir
 $csv = array_map('str_getcsv', file( $csv_path ) );
```

## Cross-verified false positives

### ⚫ XSS — `includes/pages/page.edit.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/page.edit.php
+++ b/includes/pages/page.edit.php
@@ -109 +109 @@
+                                // FIX: esc_html( $current_editor )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="hidden" id="editor" name="editor" value="<?php echo esc_attr( $current_editor ); ?>" />
```

### ⚫ XSS — `includes/pages/page.import.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/page.import.php
+++ b/includes/pages/page.import.php
@@ -98 +98 @@
+								// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 								<textarea class="widefat" rows="20" cols="100"><?php echo esc_html( $output ); ?></textarea>
```

---

```
======================================
Round Summary

Target:          shortcode-variables
Version:         5.1.7
Finding:         lfi via file
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $csv = array_map('str_getcsv', file( $csv_path ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
