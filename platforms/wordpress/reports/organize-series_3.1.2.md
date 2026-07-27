# Vulnerability Scan Report — `organize-series` v3.1.2

- Generated: 2026-07-26 23:55:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4eb85101e09844fa3b7a176395f7b9bb1fede83ee2421ec0397b5dd6f5b8d52b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 16 |

## Findings (candidates / confirmed)

### 🟠 RCE — `addons/grouping/legacy-includes.php:827` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/addons/grouping/legacy-includes.php
+++ b/addons/grouping/legacy-includes.php
@@ -827 +827 @@
+    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
     extract($_POST, EXTR_SKIP);
```

### 🟠 RCE — `addons/grouping/legacy-includes.php:846` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/addons/grouping/legacy-includes.php
+++ b/addons/grouping/legacy-includes.php
@@ -846 +846 @@
+    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
     extract($_POST, EXTR_SKIP);
```

### 🟠 RCE — `addons/grouping/legacy-includes.php:858` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/addons/grouping/legacy-includes.php
+++ b/addons/grouping/legacy-includes.php
@@ -858 +858 @@
+    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
     extract($_POST, EXTR_SKIP);
```

### 🟠 RCE — `addons/publisher/series_issue_manager.php:224` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -224 +224 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
         extract($_POST, EXTR_SKIP);
```

### 🟠 RCE — `orgSeries-manage.php:151` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/orgSeries-manage.php
+++ b/orgSeries-manage.php
@@ -151 +151 @@
+	// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 	extract($_POST, EXTR_SKIP);
```

### 🟠 RCE — `orgSeries-manage.php:169` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/orgSeries-manage.php
+++ b/orgSeries-manage.php
@@ -169 +169 @@
+	// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 	extract($_POST, EXTR_SKIP);
```

### 🟡 SSRF — `src/libraries/edd/PluginUpdater.php:419` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/libraries/edd/PluginUpdater.php
+++ b/src/libraries/edd/PluginUpdater.php
@@ -419 +419 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `src/libraries/edd/PluginUpdater.php:427` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/libraries/edd/PluginUpdater.php
+++ b/src/libraries/edd/PluginUpdater.php
@@ -427 +427 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🔵 RCE — `addons/post-details/post-details.php:139` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/addons/post-details/post-details.php
+++ b/addons/post-details/post-details.php
@@ -139 +139 @@
+                        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                         $value = is_array($value) ? map_deep($value, $sanitize_cb) : call_user_func($sanitize_cb, $value);
```

### 🔵 RCE — `addons/post-details/post-details.php:143` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/addons/post-details/post-details.php
+++ b/addons/post-details/post-details.php
@@ -143 +143 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                     $value = is_array($value) ? $value : call_user_func($sanitize_cb, $value);
```

### 🔵 RCE — `addons/post-navigation/post-navigation.php:184` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/addons/post-navigation/post-navigation.php
+++ b/addons/post-navigation/post-navigation.php
@@ -184 +184 @@
+                        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                         $value = is_array($value) ? map_deep($value, $sanitize_cb) : call_user_func($sanitize_cb, $value);
```

### 🔵 RCE — `addons/post-navigation/post-navigation.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/addons/post-navigation/post-navigation.php
+++ b/addons/post-navigation/post-navigation.php
@@ -188 +188 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                     $value = is_array($value) ? $value : call_user_func($sanitize_cb, $value);
```

## Cross-verified false positives

### ⚫ XSS — `addons/publisher/series-publish-post-table.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series-publish-post-table.php
+++ b/addons/publisher/series-publish-post-table.php
@@ -213 +213 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_text_field($_REQUEST['orderby'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series-publish-post-table.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series-publish-post-table.php
+++ b/addons/publisher/series-publish-post-table.php
@@ -216 +216 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_text_field($_REQUEST['order'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series-publish-post-table.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series-publish-post-table.php
+++ b/addons/publisher/series-publish-post-table.php
@@ -219 +219 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="page" value="' . esc_attr(sanitize_text_field($_REQUEST['page'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series-publish-post-table.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series-publish-post-table.php
+++ b/addons/publisher/series-publish-post-table.php
@@ -222 +222 @@
+            // FIX: esc_html( $_REQUEST['action'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="action" value="' . esc_attr(sanitize_text_field($_REQUEST['action'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series-publish-post-table.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series-publish-post-table.php
+++ b/addons/publisher/series-publish-post-table.php
@@ -225 +225 @@
+            // FIX: esc_html( $_REQUEST['series_ID'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="series_ID" value="' . esc_attr(sanitize_text_field($_REQUEST['series_ID'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series-publish-post-table.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series-publish-post-table.php
+++ b/addons/publisher/series-publish-post-table.php
@@ -228 +228 @@
+            // FIX: esc_html( $_REQUEST['cat'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="cat" value="' . esc_attr(sanitize_text_field($_REQUEST['cat'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series-publish-post-table.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series-publish-post-table.php
+++ b/addons/publisher/series-publish-post-table.php
@@ -232 +232 @@
+            // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="s" value="' . esc_attr(sanitize_text_field($_REQUEST['s'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:672` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -672 +672 @@
+                            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_text_field($_REQUEST['orderby'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -675 +675 @@
+                            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_text_field($_REQUEST['order'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -678 +678 @@
+                            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<input type="hidden" name="page" value="' . esc_attr(sanitize_text_field($_REQUEST['page'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:805` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -805 +805 @@
+                        // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_text_field($_REQUEST['orderby'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:808` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -808 +808 @@
+                        // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_text_field($_REQUEST['order'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:811` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -811 +811 @@
+                        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<input type="hidden" name="page" value="' . esc_attr(sanitize_text_field($_REQUEST['page'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:880` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -880 +880 @@
+                                        // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                                         echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_text_field($_REQUEST['orderby'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:883` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -883 +883 @@
+                                        // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
                                         echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_text_field($_REQUEST['order'])) . '" />';
```

### ⚫ XSS — `addons/publisher/series_issue_manager.php:886` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/publisher/series_issue_manager.php
+++ b/addons/publisher/series_issue_manager.php
@@ -886 +886 @@
+                                        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                         echo '<input type="hidden" name="page" value="' . esc_attr(sanitize_text_field($_REQUEST['page'])) . '" />';
```

---

```
======================================
Round Summary

Target:          organize-series
Version:         3.1.2
Finding:         rce via extract
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 16
Root Cause:      extract($_POST, EXTR_SKIP);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
