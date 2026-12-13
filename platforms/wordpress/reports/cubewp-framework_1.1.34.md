# Vulnerability Scan Report — `cubewp-framework` v1.1.34

- Generated: 2026-12-12 11:40:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `863d232d10897c0dfb35603218f4271efe372fc68cd437ea3fc6a80c65df41fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 PRIVILEGE_ESCALATION — `cube/importer/wordpress-importer.php:391` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/cube/importer/wordpress-importer.php
+++ b/cube/importer/wordpress-importer.php
@@ -391 +391 @@
+						// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 						$user_id = wp_insert_user( $user_data );
```

### 🟡 DESERIALIZE — `cube/classes/class-cubewp-relationships.php:263` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cube/classes/class-cubewp-relationships.php
+++ b/cube/classes/class-cubewp-relationships.php
@@ -263 +263 @@
+// FIX: json_decode($relation_data) OR unserialize($relation_data, ['allowed_classes' => false])
 $relation_data = is_serialized( $query_results['relation_data'] ) ? unserialize( $query_results['relation_data'] ) : $query_results['relation_data'];
```

### 🟡 SQLI — `cube/modules/custom-fields/class-cubewp-relationships.php:261` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cube/modules/custom-fields/class-cubewp-relationships.php
+++ b/cube/modules/custom-fields/class-cubewp-relationships.php
@@ -261 +261 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $query_results )   /* never interpolate raw */
 $query_results = $this->wp_db->get_row( "SELECT * FROM {$this->wp_db->prefix}cube_relationships WHERE ID = '{$relation_id}' ", ARRAY_A );
```

### 🟡 DESERIALIZE — `cube/modules/custom-fields/class-cubewp-relationships.php:263` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cube/modules/custom-fields/class-cubewp-relationships.php
+++ b/cube/modules/custom-fields/class-cubewp-relationships.php
@@ -263 +263 @@
+// FIX: json_decode($relation_data) OR unserialize($relation_data, ['allowed_classes' => false])
 $relation_data = is_serialized( $query_results['relation_data'] ) ? unserialize( $query_results['relation_data'] ) : $query_results['relation_data'];
```

### 🟢 OPTIONS_WRITE — `cube/modules/settings/class-cubewp-settings-ajax-hooks.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/cube/modules/settings/class-cubewp-settings-ajax-hooks.php
+++ b/cube/modules/settings/class-cubewp-settings-ajax-hooks.php
@@ -64 +64 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $update = update_option('cwpOptions', $values);
```

### 🔵 CONTENT_DELETE — `cube/modules/list-tables/class-cubewp-post-types-custom-fields-table.php:136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cube/modules/list-tables/class-cubewp-post-types-custom-fields-table.php
+++ b/cube/modules/list-tables/class-cubewp-post-types-custom-fields-table.php
@@ -136 +136 @@
+                    // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
                     wp_delete_post(sanitize_text_field(wp_unslash($_REQUEST['groupid'])), true);
```

### 🔵 CONTENT_DELETE — `cube/modules/list-tables/class-cubewp-settings-custom-fields-table.php:151` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cube/modules/list-tables/class-cubewp-settings-custom-fields-table.php
+++ b/cube/modules/list-tables/class-cubewp-settings-custom-fields-table.php
@@ -151 +151 @@
+                    // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
                     wp_delete_post(sanitize_text_field(wp_unslash($_REQUEST['groupid'])), true);
```

### 🔵 CONTENT_DELETE — `cube/modules/list-tables/class-cubewp-user-custom-fields-table.php:131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cube/modules/list-tables/class-cubewp-user-custom-fields-table.php
+++ b/cube/modules/list-tables/class-cubewp-user-custom-fields-table.php
@@ -131 +131 @@
+                    // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
                     wp_delete_post(sanitize_text_field(wp_unslash($_REQUEST['groupid'])), true);
```

### 🔵 CONTENT_DELETE — `cube/modules/theme-builder/class-cubewp-theme-builder-table.php:193` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cube/modules/theme-builder/class-cubewp-theme-builder-table.php
+++ b/cube/modules/theme-builder/class-cubewp-theme-builder-table.php
@@ -193 +193 @@
+                    // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
                     wp_delete_post(sanitize_text_field(wp_unslash($_REQUEST['template_id'])), true);
```

### 🟣 BROKEN_ACCESS_CONTROL — `cube/classes/class-cubewp-saved.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cubewp_save_post`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax cubewp_save_post() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `cube/classes/class-cubewp-saved.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cubewp_remove_saved_posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax cubewp_remove_saved_posts() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `cube/modules/custom-fields/class-cubewp-relationships.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cubewp_remove_relation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cubewp_remove_relation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `cube/classes/class-cubewp-import.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/cube/classes/class-cubewp-import.php
+++ b/cube/classes/class-cubewp-import.php
@@ -196 +196 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if (move_uploaded_file($source, $targetzip)) {
```

### ⚫ XSS — `cube/modules/settings/class-cubewp-settings-custom-fields-display.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/cube/modules/settings/class-cubewp-settings-custom-fields-display.php
+++ b/cube/modules/settings/class-cubewp-settings-custom-fields-display.php
@@ -196 +196 @@
+                            // FIX: esc_html( $group['fields'] )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped */ self::get_fields($group['fields'], $group['sub_fields']); ?>
```

### ⚫ XSS — `cube/modules/users/class-cubewp-user-custom-fields-ui.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/cube/modules/users/class-cubewp-user-custom-fields-ui.php
+++ b/cube/modules/users/class-cubewp-user-custom-fields-ui.php
@@ -110 +110 @@
+                                                               // FIX: esc_html( $group['user_roles'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                echo /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped */ self::_get_user_roles($group['user_roles']);
```

### ⚫ XSS — `cube/modules/users/class-cubewp-user-custom-fields-ui.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/cube/modules/users/class-cubewp-user-custom-fields-ui.php
+++ b/cube/modules/users/class-cubewp-user-custom-fields-ui.php
@@ -194 +194 @@
+                                    // FIX: esc_html( $group['fields'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <?php echo /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped */ self::get_fields($group['fields'], $group['sub_fields']); ?>
```

### ⚫ LFI — `cube/classes/class-cubewp-admin.php:460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cube/classes/class-cubewp-admin.php
+++ b/cube/classes/class-cubewp-admin.php
@@ -460 +460 @@
+              // FIX: use an allowlist; validate_file($_GET['revision']) and restrict to a known base dir
               5  => isset( $_GET['revision'] ) ? sprintf( __( '%1$s restored to revision from %2$s', 'cubewp-framework' ), $post_object->labels->singular_name, wp_post_revision_title( (int) sanitize_text_field(wp_unslash($_GET['revision'])), false ) ) : false,/* phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only use of query vars to render notice; no state change performed. WordPress.Security.NonceVerification.Missing -- Back-compat: legacy admin form may not include a nonce. */
```

### ⚫ XSS — `cube/importer/wordpress-importer.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cube/importer/wordpress-importer.php
+++ b/cube/importer/wordpress-importer.php
@@ -408 +408 @@
+							// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 							echo ' ' . esc_html( $user_id->get_error_message() );
```

### ⚫ XSS — `cube/modules/settings/class-cubewp-settings-custom-fields-display.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cube/modules/settings/class-cubewp-settings-custom-fields-display.php
+++ b/cube/modules/settings/class-cubewp-settings-custom-fields-display.php
@@ -120 +120 @@
+            // FIX: esc_html( $group['id'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" class="" name="cwp[group][id]" value="<?php echo esc_attr($group['id']); ?>">
```

### ⚫ XSS — `cube/modules/users/class-cubewp-user-custom-fields-ui.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cube/modules/users/class-cubewp-user-custom-fields-ui.php
+++ b/cube/modules/users/class-cubewp-user-custom-fields-ui.php
@@ -94 +94 @@
+                // FIX: esc_html( $group['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" class="" name="cwp[group][id]" value="<?php echo esc_attr($group['id']); ?>">
```

---

```
======================================
Round Summary

Target:          cubewp-framework
Version:         1.1.34
Finding:         privilege_escalation via wp_insert_user_role
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 8
Root Cause:      $user_id = wp_insert_user( $user_data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
