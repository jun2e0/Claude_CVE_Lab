# Vulnerability Scan Report — `proofreading` v1.2.2

- Generated: 2026-07-31 15:54:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1d6307f5b183ee0c955d47cb67720ba2eb3a48c4d30367439cc66404d664e3ad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/partials/proofreading-admin-display.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/proofreading-admin-display.php
+++ b/admin/partials/proofreading-admin-display.php
@@ -54 +54 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option("proofreading-language-default", esc_attr( sanitize_text_field(wp_unslash($_POST['proofreading-language-default'])) ) );
```

### 🔵 CONTENT_DELETE — `admin/partials/proofreading-admin-display.php:73` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb_delete, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/proofreading-admin-display.php
+++ b/admin/partials/proofreading-admin-display.php
@@ -73 +73 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				$wpdb->delete( "{$wpdb->prefix}proofreading_rules_settings", array( 'lang_code' => sanitize_text_field(wp_unslash($_POST['proofreading-language-rules-settings'])) ), array( '%s' ) );
```

## Cross-verified false positives

### ⚫ SQLI — `admin/includes/class-ajax-handler.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-ajax-handler.php
+++ b/admin/includes/class-ajax-handler.php
@@ -44 +44 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $included_rules )   /* never interpolate raw */
 		$included_rules = $wpdb->get_var($wpdb->prepare("SELECT `included_rules` FROM {$wpdb->prefix}proofreading_rules_settings WHERE lang_code = %s", sanitize_text_field(wp_unslash($_REQUEST['language']))));
```

---

```
======================================
Round Summary

Target:          proofreading
Version:         1.2.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      update_option("proofreading-language-default", esc_attr( sanitize_text_field(wp_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
