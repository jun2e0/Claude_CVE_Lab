# Vulnerability Scan Report — `wp-ultimate-exporter` v2.24.1

- Generated: 2026-08-03 10:11:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `21313634b6ea992b69b90ee42c34589c5bae4c7f383a08f073b77837e8929a78`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `exportExtensions/ExportExtension.php:185` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/exportExtensions/ExportExtension.php
+++ b/exportExtensions/ExportExtension.php
@@ -185 +185 @@
+			// FIX: esc_html( $debug_log )   /* or esc_attr / wp_kses_post depending on context */
 			file_put_contents($debug_log, "POST data: " . print_r($_POST, true) . "\n", FILE_APPEND);
```

### 🟠 PATH_TRAVERSAL — `exportExtensions/ExportExtension.php:185` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/exportExtensions/ExportExtension.php
+++ b/exportExtensions/ExportExtension.php
@@ -185 +185 @@
+			// FIX: sanitize_file_name( basename( $debug_log ) ) + base-dir containment check
 			file_put_contents($debug_log, "POST data: " . print_r($_POST, true) . "\n", FILE_APPEND);
```

### 🟡 SQLI — `exportExtensions/ExportExtension.php:433` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/exportExtensions/ExportExtension.php
+++ b/exportExtensions/ExportExtension.php
@@ -433 +433 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $products )   /* never interpolate raw */
 $products = $wpdb->get_col($products);
```

### 🟡 SQLI — `exportExtensions/ExportExtension.php:460` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/exportExtensions/ExportExtension.php
+++ b/exportExtensions/ExportExtension.php
@@ -460 +460 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $extracted_id )   /* never interpolate raw */
 $extracted_id = $wpdb->get_col($extracted_ids);
```

### 🟡 SQLI — `exportExtensions/ExportExtension.php:464` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/exportExtensions/ExportExtension.php
+++ b/exportExtensions/ExportExtension.php
@@ -464 +464 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $parent_id )   /* never interpolate raw */
 $parent_id = $wpdb->get_var("SELECT post_parent FROM {$wpdb->prefix}posts where ID=$ids");
```

### 🟡 SQLI — `exportExtensions/ExportExtension.php:527` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/exportExtensions/ExportExtension.php
+++ b/exportExtensions/ExportExtension.php
@@ -527 +527 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $get_total_row_count )   /* never interpolate raw */
 $get_total_row_count = $wpdb->get_col($get_post_ids);
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-ultimate-exporter.php:115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:upgrade_notices_csv_bro`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler dismiss_function() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-ultimate-exporter.php:112` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:get_plugin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax check_parent_plugin_version() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-ultimate-exporter.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upgrade_notices_csv_bro`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_function() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-ultimate-exporter.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_function_new() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `exportExtensions/ExportExtension.php:131` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:total_records`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax totalRecords() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-ultimate-exporter
Version:         2.24.1
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      file_put_contents($debug_log, "POST data: " . print_r($_POST, true) . "\n", FILE
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
