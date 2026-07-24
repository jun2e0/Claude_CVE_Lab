# Vulnerability Scan Report — `meta-tag-manager` v3.3

- Generated: 2026-07-24 12:23:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d807fc207ff36c304b9f2ab091ff1f61cbbb58afece5b387ff05cd448f8ecba6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `admin/notices/admin-notices.php:168` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/notices/admin-notices.php
+++ b/admin/notices/admin-notices.php
@@ -168 +168 @@
+		// FIX: esc_html( $_REQUEST['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( empty($_REQUEST['nonce']) || !wp_verify_nonce($_REQUEST['nonce'], $_REQUEST['action'].$_REQUEST['notice'].get_current_user_id() ) ) die('Invalid Nonce');
```

### 🔵 XSS — `admin/notices/admin-notices.php:189` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/notices/admin-notices.php
+++ b/admin/notices/admin-notices.php
@@ -189 +189 @@
+		// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 		echo !empty($result) ? 'Thou art dismissed!' : 'Thou shall not pass!';
```

### 🔵 OPEN_REDIRECT — `meta-tag-manager-admin.php:77` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/meta-tag-manager-admin.php
+++ b/meta-tag-manager-admin.php
@@ -77 +77 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 			wp_redirect( $url );
```

### ⚪ XSS — `admin/mtm-admin-settings.php:42` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/mtm-admin-settings.php
+++ b/admin/mtm-admin-settings.php
@@ -42 +42 @@
+			// FIX: esc_html( $tab_link )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<a href='$tab_link#$tab_key' id='mtm-menu-$tab_key' class='nav-tab $active_class'>$tab_name</a>";
```

### ⚪ XSS — `admin/settings/open-graph.php:76` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/settings/open-graph.php
+++ b/admin/settings/open-graph.php
@@ -76 +76 @@
+	// FIX: esc_html( $_GET['og_test'] )   /* or esc_attr / wp_kses_post depending on context */
 	if( !empty($_GET['og_test']) && $_GET['og_test'] == 'google' ) echo '<script type="text/javascript">window.open("'. $test_url_google .'");</script>';
```

### ⚪ XSS — `admin/settings/open-graph.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/settings/open-graph.php
+++ b/admin/settings/open-graph.php
@@ -77 +77 @@
+	// FIX: esc_html( $_GET['og_test'] )   /* or esc_attr / wp_kses_post depending on context */
 	if( !empty($_GET['og_test']) && $_GET['og_test'] == 'fb' ) echo '<script type="text/javascript">window.open("'. $test_url_fb .'");</script>';
```

### ⚪ XSS — `admin/settings/open-graph.php:78` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/settings/open-graph.php
+++ b/admin/settings/open-graph.php
@@ -78 +78 @@
+	// FIX: esc_html( $_GET['og_test'] )   /* or esc_attr / wp_kses_post depending on context */
 	if( !empty($_GET['og_test']) && $_GET['og_test'] == 'twitter' ) echo '<script type="text/javascript">window.open("'. $test_url_twitter .'");</script>';
```

### ⚪ XSS — `admin/settings/schema.php:331` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/settings/schema.php
+++ b/admin/settings/schema.php
@@ -331 +331 @@
+	// FIX: esc_html( $_GET['schema_test'] )   /* or esc_attr / wp_kses_post depending on context */
 	if( !empty($_GET['schema_test']) && $_GET['schema_test'] == 'google' ) echo '<script type="text/javascript">window.open("'. $test_url_google .'");</script>';
```

### ⚪ XSS — `admin/settings/schema.php:332` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/settings/schema.php
+++ b/admin/settings/schema.php
@@ -332 +332 @@
+	// FIX: esc_html( $_GET['schema_test'] )   /* or esc_attr / wp_kses_post depending on context */
 	if( !empty($_GET['schema_test']) && $_GET['schema_test'] == 'schema.org' ) echo '<script type="text/javascript">window.open("'. $test_url_schemaorg .'");</script>';
```

## Cross-verified false positives

### ⚫ XSS — `admin/mtm-admin-settings.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/mtm-admin-settings.php
+++ b/admin/mtm-admin-settings.php
@@ -93 +93 @@
+						// FIX: esc_html( $_REQUEST['mtm_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="mtm-menu-<?php echo esc_attr($_REQUEST['mtm_tab']) ?> mtm-menu-group">
```

---

```
======================================
Round Summary

Target:          meta-tag-manager
Version:         3.3
Finding:         xss via die/exit
Status:          inconclusive_authgated
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      if( empty($_REQUEST['nonce']) || !wp_verify_nonce($_REQUEST['nonce'], $_REQUEST[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
