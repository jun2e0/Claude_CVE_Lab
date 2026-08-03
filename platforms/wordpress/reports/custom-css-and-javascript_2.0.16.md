# Vulnerability Scan Report — `custom-css-and-javascript` v2.0.16

- Generated: 2026-08-03 02:37:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f5a42108d652c290967f8383decab45a5942d0e51a89831ffe48955344a430f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 6 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 PATH_TRAVERSAL — `custom-css-and-javascript.php:126` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-css-and-javascript.php
+++ b/custom-css-and-javascript.php
@@ -126 +126 @@
+	// FIX: sanitize_file_name( basename( $outputFile ) ) + base-dir containment check
 	if (file_put_contents($outputFile, $post->post_content) === false)
```

### 🔵 OPTIONS_WRITE — `custom-css-and-javascript.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-css-and-javascript.php
+++ b/custom-css-and-javascript.php
@@ -129 +129 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('hm_custom_'.$_POST['mode'].'_minify', false);
```

### 🔵 OPTIONS_WRITE — `custom-css-and-javascript.php:131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-css-and-javascript.php
+++ b/custom-css-and-javascript.php
@@ -131 +131 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('hm_custom_'.$_POST['mode'].'_minify', true);
```

### 🔵 OPTIONS_WRITE — `custom-css-and-javascript.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-css-and-javascript.php
+++ b/custom-css-and-javascript.php
@@ -146 +146 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('hm_custom_'.$_POST['mode'].'_ver', time());
```

### 🔵 CONTENT_DELETE — `custom-css-and-javascript.php:187` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_delete_post, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-css-and-javascript.php
+++ b/custom-css-and-javascript.php
@@ -187 +187 @@
+	// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 	if (!wp_delete_post($post->ID, true))
```

### 🔵 LFI — `custom-css-and-javascript.php:238` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-css-and-javascript.php
+++ b/custom-css-and-javascript.php
@@ -238 +238 @@
+			// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 			$contents = file_get_contents($customFile);
```

### 🟣 BROKEN_ACCESS_CONTROL — `custom-css-and-javascript.php:328` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hm_custom_css_js_rd_notice_hide`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hm_custom_css_js_rd_notice_hide() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          custom-css-and-javascript
Version:         2.0.16
Finding:         path_traversal via file_put_contents
Status:          inconclusive_authgated
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      if (file_put_contents($outputFile, $post->post_content) === false)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
