# Vulnerability Scan Report — `grandranker` v1.8.5

- Generated: 2026-12-13 00:51:39Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `16beb53079e4d63b9ba6c439086b1e73bc3bcf1f8f077dac358eab906840ec26`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `grandranker.php:43` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $payload)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/grandranker.php
+++ b/grandranker.php
@@ -43 +43 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(GRANDRANKER_OPT_INDEXNOW_KEY, $key);
```

### 🟢 FILE_UPLOAD — `grandranker.php:1203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $post_id/$url)]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/grandranker.php
+++ b/grandranker.php
@@ -1203 +1203 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $tmp = download_url($url, GRANDRANKER_DOWNLOAD_TIMEOUT);
```

### 🟢 FILE_UPLOAD — `grandranker.php:1209` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $post_id/$url)]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/grandranker.php
+++ b/grandranker.php
@@ -1209 +1209 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload($file, $post_id);
```

### 🟢 FILE_DELETE — `grandranker.php:1212` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $post_id/$url)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/grandranker.php
+++ b/grandranker.php
@@ -1212 +1212 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($tmp);
```

### 🟢 XSS — `grandranker.php:2128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/grandranker.php
+++ b/grandranker.php
@@ -2128 +2128 @@
+// FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
 <details class="grandranker-key-toggle"<?php echo ($error !== '' || $connection_key !== '') ? ' open' : ''; ?>>
```

### ⚪ OPTIONS_WRITE — `grandranker.php:118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/grandranker.php
+++ b/grandranker.php
@@ -118 +118 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option(GRANDRANKER_OPT_SECRET, $body['data']['signing_secret']);
```

### ⚪ OPTIONS_WRITE — `grandranker.php:180` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/grandranker.php
+++ b/grandranker.php
@@ -180 +180 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option(GRANDRANKER_OPT_TOKEN, $body['api_token']);
```

### ⚪ OPTIONS_WRITE — `grandranker.php:181` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/grandranker.php
+++ b/grandranker.php
@@ -181 +181 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option(GRANDRANKER_OPT_SECRET, $body['signing_secret']);
```

### 🔶 XSS — `grandranker.php:786` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          grandranker
Version:         1.8.5
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      update_option(GRANDRANKER_OPT_INDEXNOW_KEY, $key);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
