# Vulnerability Scan Report — `siteorigin-panels` v2.35.0

- Generated: 2026-07-23 01:42:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `19cec23aff10266ff1ec9baf46c87b5d509124ddc8a6d79617d71b8b181263cf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `inc/admin-layouts.php:530` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -530 +530 @@
+					// FIX: use an allowlist; validate_file($panels_data) and restrict to a known base dir
 					$panels_data = json_decode( file_get_contents( $filename ), true );
```

### 🔵 LFI — `inc/admin-layouts.php:649` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -649 +649 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		$json = file_get_contents( $_FILES['panels_import_data']['tmp_name'] );
```

### 🔵 XSS — `inc/admin.php:1586` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -1586 +1586 @@
+		// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 		echo $form;
```

### ⚪ LFI — `inc/admin-layouts.php:710` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -710 +710 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		$json = file_get_contents( $json_file );
```

### ⚪ XSS — `inc/renderer.php:643` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/renderer.php
+++ b/inc/renderer.php
@@ -643 +643 @@
+		// FIX: esc_html( $panels_data )   /* or esc_attr / wp_kses_post depending on context */
 		echo apply_filters( 'siteorigin_panels_before_content', '', $panels_data, $post_id );
```

### ⚪ XSS — `inc/renderer.php:651` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/renderer.php
+++ b/inc/renderer.php
@@ -651 +651 @@
+		// FIX: esc_html( $panels_data )   /* or esc_attr / wp_kses_post depending on context */
 		echo apply_filters( 'siteorigin_panels_after_content', '', $panels_data, $post_id );
```

### ⚪ XSS — `tpl/live-editor-preview.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tpl/live-editor-preview.php
+++ b/tpl/live-editor-preview.php
@@ -38 +38 @@
+				// FIX: esc_html( $builder_id )   /* or esc_attr / wp_kses_post depending on context */
 				echo SiteOrigin_Panels_Admin::render_and_restore_post_globals( $builder_id, true, $data );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin-layouts.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_panels_directory_enable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax action_directory_enable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/installer/siteorigin-installer.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_installer_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax installer_status_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/installer/inc/admin.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_installer_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/admin-layouts.php:660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -660 +660 @@
+		// FIX: esc_html( $panels_data )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_json_encode( $panels_data );
```

### ⚫ XSS — `inc/admin.php:1495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -1495 +1495 @@
+		// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo self::render_and_restore_post_globals( (int) $_POST['post_id'], false, $panels_data );
```

---

```
======================================
Round Summary

Target:          siteorigin-panels
Version:         2.35.0
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      10  FalsePositives(x-verified): 2
Root Cause:      $panels_data = json_decode( file_get_contents( $filename ), true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
