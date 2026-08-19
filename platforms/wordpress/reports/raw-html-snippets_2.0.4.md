# Vulnerability Scan Report — `raw-html-snippets` v2.0.4

- Generated: 2026-08-19 01:05:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `564f0a56bbea80cc9115fbedf92fa696291f926a7c22f0b19c727cf8b0fc92e0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 9 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `raw-html-snippets.php:71` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches delete_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -71 +71 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\delete_option( 'rhs_snippet-' . $_GET['rhs_del'] );
```

### 🔵 OPTIONS_WRITE — `raw-html-snippets.php:78` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -78 +78 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_option('rhs_snippet_list', $snippet_list);
```

### 🔵 OPTIONS_WRITE — `raw-html-snippets.php:210` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -210 +210 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_option( 'rhs_snippet-' . $snippet_id, $snippet );
```

### 🔵 XSS — `raw-html-snippets.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -220 +220 @@
+	// FIX: esc_html( $snippet_id )   /* or esc_attr / wp_kses_post depending on context */
 	<h2>Edit Raw HTML Snippet: &quot;<?php echo \esc_html($snippet_id); ?>&quot;</h2>
```

### 🔵 XSS — `raw-html-snippets.php:236` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -236 +236 @@
+				// FIX: esc_html( $clean['snippet_code'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo \esc_attr( $clean['snippet_code'] );
```

### 🔵 OPTIONS_WRITE — `raw-html-snippets.php:278` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -278 +278 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_option( 'rhs_snippet_list', $snippet_list );
```

### 🔵 OPTIONS_WRITE — `raw-html-snippets.php:279` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -279 +279 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_option( 'rhs_snippet-' . $snippet_id, $clean['snippet_code'] );
```

### 🔵 XSS — `raw-html-snippets.php:307` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -307 +307 @@
+				// FIX: esc_html( $clean['snippet_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo \esc_attr( $clean['snippet_id'] );
```

### 🔵 XSS — `raw-html-snippets.php:314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -314 +314 @@
+				// FIX: esc_html( $clean['snippet_code'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo \esc_attr( $clean['snippet_code'] );
```

## Cross-verified false positives

### ⚫ XSS — `raw-html-snippets.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -134 +134 @@
+			// FIX: esc_html( $snippet_id )   /* or esc_attr / wp_kses_post depending on context */
 			<?php echo \esc_html($snippet_id);?>
```

### ⚫ XSS — `raw-html-snippets.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -136 +136 @@
-				<a href="?page=raw-html-snippets&amp;edit=<?php echo \rawurlencode( $snippet_id ); ?>">Edit</a> | 
+				// FIX: esc_html( $snippet_id )   /* or esc_attr / wp_kses_post depending on context */
+				<a href="?page=raw-html-snippets&amp;edit=<?php echo \rawurlencode( $snippet_id ); ?>">Edit</a> |
```

### ⚫ XSS — `raw-html-snippets.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -137 +137 @@
+				// FIX: esc_html( $snippet_id )   /* or esc_attr / wp_kses_post depending on context */
 				<span class="trash"><a class="submitdelete" onclick="return confirm('Are you sure you want to delete this snippet?');" href="?page=raw-html-snippets&amp;rhs_nonce=<?php echo esc_attr(wp_create_nonce('rhs_delete')); ?>&amp;rhs_del=<?php echo esc_attr($snippet_id); ?>">Delete</a></span>
```

### ⚫ XSS — `raw-html-snippets.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -141 +141 @@
+			// FIX: esc_html( $index )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="rhs-<?php echo (int) $index + 1; ?>" type="text" readonly value="<?php echo \esc_attr( '[raw_html_snippet id="' . \esc_attr( $snippet_id ) . '"]'	); ?>" class="widefat">
```

### ⚫ XSS — `raw-html-snippets.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -148 +148 @@
-			<a href="?page=raw-html-snippets&amp;edit=<?php echo \rawurlencode( $snippet_id ); ?>">Edit Snippet</a> | 
+			// FIX: esc_html( $snippet_id )   /* or esc_attr / wp_kses_post depending on context */
+			<a href="?page=raw-html-snippets&amp;edit=<?php echo \rawurlencode( $snippet_id ); ?>">Edit Snippet</a> |
```

### ⚫ XSS — `raw-html-snippets.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -149 +149 @@
+			// FIX: esc_html( $snippet_id )   /* or esc_attr / wp_kses_post depending on context */
 			<span class="trash"><a onclick="return confirm('Are you sure you want to delete this snippet?');" href="?page=raw-html-snippets&amp;rhs_nonce=<?php echo esc_attr(wp_create_nonce('rhs_delete')); ?>&amp;rhs_del=<?php echo rawurlencode($snippet_id); ?>">Delete Snippet</a></span>
```

### ⚫ XSS — `raw-html-snippets.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/raw-html-snippets.php
+++ b/raw-html-snippets.php
@@ -242 +242 @@
+			// FIX: esc_html( $snippet_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="button" class="button" value="Delete This Snippet" onclick="if ( confirm('Are you sure you want to delete this snippet?') ) window.location = '?page=raw-html-snippets&amp;rhs_del=<?php echo esc_attr($snippet_id); ?>&amp;rhs_nonce=<?php echo esc_attr(wp_create_nonce('rhs_delete')); ?>';" />
```

---

```
======================================
Round Summary

Target:          raw-html-snippets
Version:         2.0.4
Finding:         options_write via delete_option
Status:          inconclusive_authgated
Candidates:      9  FalsePositives(x-verified): 7
Root Cause:      \delete_option( 'rhs_snippet-' . $_GET['rhs_del'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
