# Vulnerability Scan Report — `wp-layouts` v0.6.22

- Generated: 2026-08-30 00:46:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32741a1725d9f9a3b6fe60613975499a23a95f6b731aa7fc67350b6243d6cbd0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/downloader.php:43` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/downloader.php
+++ b/includes/downloader.php
@@ -43 +43 @@
+// FIX: json_decode($job) OR unserialize($job, ['allowed_classes' => false])
 $job = @unserialize(@base64_decode( implode('', $jobChunks) ));
```

### 🟡 LFI — `includes/site-import-page.php:24` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/site-import-page.php
+++ b/includes/site-import-page.php
@@ -24 +24 @@
+// FIX: use an allowlist; validate_file($step) and restrict to a known base dir
 include( __DIR__.'/site-import/step'.( (int) $step ).'.php' );
```

### 🟡 LFI — `includes/uploader.php:113` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/uploader.php
+++ b/includes/uploader.php
@@ -113 +113 @@
+// FIX: use an allowlist; validate_file($requestContents) and restrict to a known base dir
 $requestContents = @file_get_contents($requestPath);
```

### 🔵 XSS — `includes/export-ajax.php:85` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/export-ajax.php
+++ b/includes/export-ajax.php
@@ -85 +85 @@
+			// FIX: esc_html( $_POST['formIds'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo AGSLayoutsSiteExportCalderaForms::exportForms( array_intersect($_POST['formIds'], $allFormIds) );
```

### 🔵 XSS — `includes/export-ajax.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/export-ajax.php
+++ b/includes/export-ajax.php
@@ -96 +96 @@
+			// FIX: esc_html( $_POST['themeOptions'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo ags_layouts_xto_export( !empty($_POST['themeOptions']), empty($_POST['pluginOptions']) ? array() : $_POST['pluginOptions'] );
```

## Cross-verified false positives

### ⚫ XSS — `includes/site-export-packager-page.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/site-export-packager-page.php
+++ b/includes/site-export-packager-page.php
@@ -19 +19 @@
+					// FIX: esc_html( $_GET['mode'] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="hook"<?php if (isset($_GET['mode']) && $_GET['mode'] == 'hook') echo(' selected'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>><?php esc_html_e('Theme Demo Data Hook', 'wp-layouts-td');?></option>
```

### ⚫ XSS — `integrations/SiteImporter/edit-page.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/integrations/SiteImporter/edit-page.php
+++ b/integrations/SiteImporter/edit-page.php
@@ -53 +53 @@
+// FIX: esc_html( $_GET['edit'] )   /* or esc_attr / wp_kses_post depending on context */
 var agsLayoutsSiteImporterEditId = <?php echo( (int) $_GET['edit'] ); ?>;
```

---

```
======================================
Round Summary

Target:          wp-layouts
Version:         0.6.22
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      $job = @unserialize(@base64_decode( implode('', $jobChunks) ));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
