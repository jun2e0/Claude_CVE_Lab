# Vulnerability Scan Report — `updraftplus` v1.26.5

- Generated: 2026-07-17 02:25:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82c7e88b4fa24cb8b336a80199bbdb184f18e67b83530376cfe800b7a2f9a44b`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 8 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 16 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `admin.php:2006` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -2006 +2006 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo $results; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped --the escaping should take place at the time the caller of this ajax handler receives a response from its request possibly after calling wp_remote_*() or JS jQuery.ajax()
```

### 🟡 XSS — `admin.php:2008` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -2008 +2008 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo json_encode($results);
```

### 🟡 XSS — `central/host.php:145` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/central/host.php
+++ b/central/host.php
@@ -145 +145 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo $results; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- We don't escape here to avoid double escaping and keep the HTML code needed by the receiver of this request.
```

### 🟡 XSS — `central/host.php:147` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/central/host.php
+++ b/central/host.php
@@ -147 +147 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo json_encode($results);
```

### 🟡 XSS — `methods/updraftvault.php:981` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/methods/updraftvault.php
+++ b/methods/updraftvault.php
@@ -981 +981 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo json_encode($response);
```

### 🔵 RCE — `admin.php:1977` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -1977 +1977 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $results ) + allowlist
 				$results = call_user_func(array($commands, $subaction), $data);
```

### 🔵 XSS — `admin.php:2019` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -2019 +2019 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo json_encode($this->get_activejobs_list(UpdraftPlus_Manipulation_Functions::wp_unslash($_GET)));
```

### 🔵 XSS — `admin.php:2041` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -2041 +2041 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo $this->http_get(UpdraftPlus_Manipulation_Functions::wp_unslash($request_uri), $curl); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- It's not HTML content; the output is in JSON format which can't be escaped
```

### 🔵 XSS — `admin.php:3259` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -3259 +3259 @@
+			// FIX: esc_html( $_GET['updraft_restore_success'] )   /* or esc_attr / wp_kses_post depending on context */
 			if (isset($_GET['updraft_restore_success'])) echo '</div>';
```

### 🔵 XSS — `admin.php:6155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -6155 +6155 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			if (empty($_POST) || empty($_POST['subaction']) || 'savesettings' != $_POST['subaction'] || !isset($post_nonce) || !is_user_logged_in() || !UpdraftPlus_Options::user_can_manage() || !wp_verify_nonce($post_nonce, 'updraftplus-settings-nonce')) die('Security check');
```

### 🔵 XSS — `admin.php:6186` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -6186 +6186 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			if (empty($_POST) || empty($_POST['subaction']) || 'importsettings' != $_POST['subaction'] || !isset($post_nonce) || !is_user_logged_in() || !UpdraftPlus_Options::user_can_manage() || !wp_verify_nonce($post_nonce, 'updraftplus-settings-nonce')) die('Security check');
```

### 🔵 XSS — `admin.php:6188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -6188 +6188 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			if (empty($_POST['settings']) || !is_string($_POST['settings'])) die('Invalid data');
```

### 🔵 RCE — `central/host.php:115` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/central/host.php
+++ b/central/host.php
@@ -115 +115 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $results ) + allowlist
 					$results = call_user_func(array($updraftcentral_main, $subaction), $data);
```

### ⚪ LFI — `admin.php:5676` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -5676 +5676 @@
+		// FIX: use an allowlist; validate_file($_REQUEST['action']) and restrict to a known base dir
 		if (isset($_REQUEST['action']) && 'updraft_ajaxrestore_continue' === $_REQUEST['action']) { // unlike updraft_ajaxrestore which requires nonce to start a new restoration, updraft_ajaxrestore_continue doesn't require nonces at all so additional checks are required
```

### ⚪ RCE — `class-updraftplus.php:1100` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-updraftplus.php
+++ b/class-updraftplus.php
@@ -1100 +1100 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $logging_function ) + allowlist
 		call_user_func($logging_function, $logline);
```

## Cross-verified false positives

### ⚫ XSS — `options.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -187 +187 @@
+			// FIX: esc_html( $referer )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="_wp_http_referer" value="'. esc_attr($referer) . '" />';
```

---

```
======================================
Round Summary

Target:          updraftplus
Version:         1.26.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      15  FalsePositives(x-verified): 1
Root Cause:      echo $results; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped 
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
