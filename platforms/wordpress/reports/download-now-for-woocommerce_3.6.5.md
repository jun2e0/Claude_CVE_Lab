# Vulnerability Scan Report — `download-now-for-woocommerce` v3.6.5

- Generated: 2026-07-25 02:01:38Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `eccdddebc2b13eb5866e50be17c7a380b000c22a9c834c067c324544907c88dd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 15 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/Legacy/somdn-plugin-settings.php:1291` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Legacy/somdn-plugin-settings.php
+++ b/includes/Legacy/somdn-plugin-settings.php
@@ -1291 +1291 @@
+    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=home" class="nav-tab <?php echo $active_tab == 'home' ? 'nav-tab-active' : ''; ?>">Home</a>
```

### 🟠 XSS — `includes/Legacy/somdn-plugin-settings.php:1293` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Legacy/somdn-plugin-settings.php
+++ b/includes/Legacy/somdn-plugin-settings.php
@@ -1293 +1293 @@
+    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=settings" class="nav-tab <?php echo $active_tab == 'settings' ? 'nav-tab-active' : ''; ?>">Settings</a>
```

### 🟠 XSS — `includes/Legacy/somdn-plugin-settings.php:1308` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Legacy/somdn-plugin-settings.php
+++ b/includes/Legacy/somdn-plugin-settings.php
@@ -1308 +1308 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=settings&section=general" class="<?php echo $active_section == 'general' ? 'current' : ''; ?>">General</a> | </li>
```

### 🟠 XSS — `includes/Legacy/somdn-plugin-settings.php:1310` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Legacy/somdn-plugin-settings.php
+++ b/includes/Legacy/somdn-plugin-settings.php
@@ -1310 +1310 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=settings&section=single" class="<?php echo $active_section == 'single' ? 'current' : ''; ?>">Single Files</a> | </li>
```

### 🟠 XSS — `includes/Legacy/somdn-plugin-settings.php:1312` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Legacy/somdn-plugin-settings.php
+++ b/includes/Legacy/somdn-plugin-settings.php
@@ -1312 +1312 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=settings&section=multiple" class="<?php echo $active_section == 'multiple' ? 'current' : ''; ?>">Multiple Files</a> | </li>
```

### 🟠 XSS — `includes/Legacy/somdn-plugin-settings.php:1314` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Legacy/somdn-plugin-settings.php
+++ b/includes/Legacy/somdn-plugin-settings.php
@@ -1314 +1314 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=settings&section=owned" class="<?php echo $active_section == 'owned' ? 'current' : ''; ?>">Owned Products</a> | </li>
```

### 🟠 XSS — `includes/Legacy/somdn-plugin-settings.php:1316` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Legacy/somdn-plugin-settings.php
+++ b/includes/Legacy/somdn-plugin-settings.php
@@ -1316 +1316 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=settings&section=docviewer" class="<?php echo $active_section == 'docviewer' ? 'current' : ''; ?>">PDF Settings</a> <?php //<span class="som-settings-ui-new">New</span> ?></li>
```

### 🟠 XSS — `includes/settings/specific/rest-endpoints/class-stats-endpoint.php:787` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/settings/specific/rest-endpoints/class-stats-endpoint.php
+++ b/includes/settings/specific/rest-endpoints/class-stats-endpoint.php
@@ -787 +787 @@
+            // FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
             error_log('Free Downloads Stats - Save request body: ' . print_r($body, true));
```

### 🟠 XSS — `woo-files/somdn-woo-settings-support.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-files/somdn-woo-settings-support.php
+++ b/woo-files/somdn-woo-settings-support.php
@@ -22 +22 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=support&section=guide" class="<?php echo $active_section == 'guide' ? 'current' : ''; ?>">Guide</a> | </li>
```

### 🟠 XSS — `woo-files/somdn-woo-settings-support.php:23` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-files/somdn-woo-settings-support.php
+++ b/woo-files/somdn-woo-settings-support.php
@@ -23 +23 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=support&section=features" class="<?php echo $active_section == 'features' ? 'current' : ''; ?>">Features</a> | </li>
```

### 🟠 XSS — `woo-files/somdn-woo-settings-support.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-files/somdn-woo-settings-support.php
+++ b/woo-files/somdn-woo-settings-support.php
@@ -24 +24 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=support&section=shortcodes" class="<?php echo $active_section == 'shortcodes' ? 'current' : ''; ?>">Shortcodes</a> | </li>
```

### 🟠 XSS — `woo-files/somdn-woo-settings-support.php:25` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-files/somdn-woo-settings-support.php
+++ b/woo-files/somdn-woo-settings-support.php
@@ -25 +25 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=support&section=settings" class="<?php echo $active_section == 'settings' ? 'current' : ''; ?>">Settings Explained</a> | </li>
```

### 🟠 XSS — `woo-files/somdn-woo-settings-support.php:26` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-files/somdn-woo-settings-support.php
+++ b/woo-files/somdn-woo-settings-support.php
@@ -26 +26 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=support&section=faq" class="<?php echo $active_section == 'faq' ? 'current' : ''; ?>">FAQs</a> | </li>
```

### 🟠 XSS — `woo-files/somdn-woo-settings-support.php:27` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-files/somdn-woo-settings-support.php
+++ b/woo-files/somdn-woo-settings-support.php
@@ -27 +27 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=support&section=error_logs" class="<?php echo $active_section == 'error_logs' ? 'current' : ''; ?>">Error Logs & Debug</a> | </li>
```

### 🟠 XSS — `woo-files/somdn-woo-settings-support.php:29` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-files/somdn-woo-settings-support.php
+++ b/woo-files/somdn-woo-settings-support.php
@@ -29 +29 @@
+      // FIX: esc_html( $active_section )   /* or esc_attr / wp_kses_post depending on context */
       <li><a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=support&section=more" class="<?php echo $active_section == 'more' ? 'current' : ''; ?>">More</a></li>
```

### 🟢 LFI — `includes/settings/common/rest-endpoints/class-error-logs-endpoint.php:134` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
+++ b/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
@@ -134 +134 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file_get_contents( $full_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 LFI — `includes/settings/common/rest-endpoints/class-error-logs-endpoint.php:236` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
+++ b/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
@@ -236 +236 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( $full_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 PATH_TRAVERSAL — `includes/settings/common/rest-endpoints/class-error-logs-endpoint.php:237` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
+++ b/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
@@ -237 +237 @@
+// FIX: sanitize_file_name( basename( $full_path ) ) + base-dir containment check
 file_put_contents( $full_path, $new_entry . "\n\n" . $file_content ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
```

### 🟢 SSRF — `includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php:117` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php
+++ b/includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php
@@ -117 +117 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get($request_uri);
```

### 🟢 SSRF — `includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php:281` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $license_key/$plugin_id)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php
+++ b/includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php
@@ -281 +281 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get($request_uri);
```

### ⚪ XSS — `includes/Legacy/somdn-functions.php:628` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Legacy/somdn-functions.php
+++ b/includes/Legacy/somdn-functions.php
@@ -628 +628 @@
+  // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
   echo '<input type="hidden" name="somdn_download_key" value="' . $key . '">';
```

---

```
======================================
Round Summary

Target:          download-now-for-woocommerce
Version:         3.6.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo somdn_get_plugin_link_full(); ?>&tab=home" class="nav-tab <?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
