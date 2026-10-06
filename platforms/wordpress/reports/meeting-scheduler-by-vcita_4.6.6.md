# Vulnerability Scan Report — `meeting-scheduler-by-vcita` v4.6.6

- Generated: 2026-10-06 06:26:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc550f7b93ebaa219c3f85b58b977fd649f5d44a4dfb4a1814be0a791c31719a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `vcita-settings-functions.php:74` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vcita-settings-functions.php
+++ b/vcita-settings-functions.php
@@ -74 +74 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 require_once $file_path;
```

### 🟢 FILE_DELETE — `vcita-ajax-function.php:236` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_attachment

**Suggested fix (diff):**

```diff
--- a/vcita-ajax-function.php
+++ b/vcita-ajax-function.php
@@ -236 +236 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_attachment( $wpshd_vcita_widget[ 'widget_img' ], true );
```

### 🟢 RCE — `vcita-ajax-function.php:261` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/vcita-ajax-function.php
+++ b/vcita-ajax-function.php
@@ -261 +261 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callbacks[ 'publish' ] ) + allowlist
 call_user_func( $callbacks[ 'publish' ], $wpshd_vcita_widget, true );
```

### 🟢 RCE — `vcita-ajax-function.php:265` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/vcita-ajax-function.php
+++ b/vcita-ajax-function.php
@@ -265 +265 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callbacks[ 'trash' ] ) + allowlist
 call_user_func( $callbacks[ 'trash' ], $wpshd_vcita_widget );
```

### 🟢 OPTIONS_WRITE — `vcita-ajax-function.php:367` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vcita-ajax-function.php
+++ b/vcita-ajax-function.php
@@ -367 +367 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( WPSHD_VCITA_WIDGET_KEY, $wpshd_vcita_widget );
```

### 🔵 FILE_DELETE — `vcita-ajax-function.php:321` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vcita-ajax-function.php
+++ b/vcita-ajax-function.php
@@ -321 +321 @@
+					// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 					wp_delete_file( $movefile[ 'file' ] );
```

### 🔵 FILE_DELETE — `vcita-ajax-function.php:349` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vcita-ajax-function.php
+++ b/vcita-ajax-function.php
@@ -349 +349 @@
+					// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 					wp_delete_file( $movefile[ 'file' ] );
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `vcita-ajax-function.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vcita-ajax-function.php
+++ b/vcita-ajax-function.php
@@ -314 +314 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$movefile = wp_handle_upload( $_FILES[ 'widget_img' ], $upload_overrides );
```

### ⚫ FILE_UPLOAD — `vcita-ajax-function.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vcita-ajax-function.php
+++ b/vcita-ajax-function.php
@@ -336 +336 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$upload_id = wp_insert_attachment( $attachment, $movefile[ 'file' ] );
```

---

```
======================================
Round Summary

Target:          meeting-scheduler-by-vcita
Version:         4.6.6
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 2
Root Cause:      require_once $file_path;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
