# Vulnerability Scan Report — `wp-product-feed-manager` v2.25.0

- Generated: 2026-12-09 11:34:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27aaf9fd4bf9eb6e88f6c87513e673f893849874fc8755f8210ca83c4d327d6a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 6 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/user-interface/wppfm-backup-export-actions.php:111` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/user-interface/wppfm-backup-export-actions.php
+++ b/includes/user-interface/wppfm-backup-export-actions.php
@@ -111 +111 @@
+// FIX: esc_html( $backup_contents )   /* or esc_attr / wp_kses_post depending on context */
 echo $backup_contents; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Raw file download, not HTML output.
```

### 🟢 LFI — `includes/data/wppfm-admin-functions.php:317` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_path/$new_line)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/data/wppfm-admin-functions.php
+++ b/includes/data/wppfm-admin-functions.php
@@ -317 +317 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = @fopen( $real_path, 'a' );
```

### 🟢 PATH_TRAVERSAL — `includes/data/wppfm-admin-functions.php:348` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_path/$new_line)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/data/wppfm-admin-functions.php
+++ b/includes/data/wppfm-admin-functions.php
@@ -348 +348 @@
+// FIX: sanitize_file_name( basename( $bytes_written ) ) + base-dir containment check
 $bytes_written = @fwrite( $handle, $line_to_write );
```

### 🟢 HEADER_INJECTION — `includes/user-interface/wppfm-backup-export-actions.php:108` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/user-interface/wppfm-backup-export-actions.php
+++ b/includes/user-interface/wppfm-backup-export-actions.php
@@ -108 +108 @@
+// FIX: strip CR/LF and sanitize before header( $backup_contents )
 header( 'Content-Length: ' . strlen( $backup_contents ) );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/application/class-feed-master.php:686` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wppfm_active_feed_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/data/class-wppfm-ajax-file.php:495` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/data/wppfm-admin-functions.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wppfm_channels_to_update, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/data/wppfm-admin-functions.php:897` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wppfm_latest_weblogs, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/libraries/wppfm-background-process.php:899` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/user-interface/wppfm-admin-actions.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wppfm_set_global_background_process, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/data/class-wppfm-ajax-file.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-wppfm-ajax-file.php
+++ b/includes/data/class-wppfm-ajax-file.php
@@ -70 +70 @@
+// FIX: esc_html( $categories )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $categories );
```

---

```
======================================
Round Summary

Target:          wp-product-feed-manager
Version:         2.25.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      echo $backup_contents; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNot
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
