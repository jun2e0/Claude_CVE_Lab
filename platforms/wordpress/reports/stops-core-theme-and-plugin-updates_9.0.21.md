# Vulnerability Scan Report — `stops-core-theme-and-plugin-updates` v9.0.21

- Generated: 2026-07-24 17:22:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `44e1a4cd2b9d2ffb7b9acd1f122063a10ea04657cfff8db33a8f623067a4d919`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔵 RCE — `includes/MPSUM_Admin_Ajax.php:111` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/MPSUM_Admin_Ajax.php
+++ b/includes/MPSUM_Admin_Ajax.php
@@ -111 +111 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $results ) + allowlist
 			$results = call_user_func(array($this, $sub_action ), $data);
```

### 🔵 RCE — `includes/MPSUM_Admin_Ajax.php:147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/MPSUM_Admin_Ajax.php
+++ b/includes/MPSUM_Admin_Ajax.php
@@ -147 +147 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $results ) + allowlist
 			$results = call_user_func(array($this, $subaction), $data);
```

### 🔵 XSS — `main.php:966` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -966 +966 @@
+			// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 			if (!wp_verify_nonce($nonce, 'easy-updates-manager-ajax-nonce') || empty($_POST['subaction'])) die('Security check');
```

## Cross-verified false positives

### ⚫ LFI — `includes/MPSUM_Admin_Ajax.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/MPSUM_Admin_Ajax.php
+++ b/includes/MPSUM_Admin_Ajax.php
@@ -105 +105 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		parse_str(file_get_contents('php://input'), $data);
```

### ⚫ XSS — `includes/MPSUM_List_Table.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/MPSUM_List_Table.php
+++ b/includes/MPSUM_List_Table.php
@@ -350 +350 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_text_field(wp_unslash($_REQUEST['orderby']))) . '" />';
```

### ⚫ XSS — `includes/MPSUM_List_Table.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/MPSUM_List_Table.php
+++ b/includes/MPSUM_List_Table.php
@@ -352 +352 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_text_field(wp_unslash($_REQUEST['order']))) . '" />';
```

### ⚫ XSS — `includes/MPSUM_List_Table.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/MPSUM_List_Table.php
+++ b/includes/MPSUM_List_Table.php
@@ -354 +354 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr(sanitize_text_field(wp_unslash($_REQUEST['post_mime_type']))) . '" />';
```

### ⚫ XSS — `includes/MPSUM_List_Table.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/MPSUM_List_Table.php
+++ b/includes/MPSUM_List_Table.php
@@ -356 +356 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr(sanitize_text_field(wp_unslash($_REQUEST['detached']))) . '" />';
```

---

```
======================================
Round Summary

Target:          stops-core-theme-and-plugin-updates
Version:         9.0.21
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 5
Root Cause:      $results = call_user_func(array($this, $sub_action ), $data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
