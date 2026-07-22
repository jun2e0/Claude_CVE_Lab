# Vulnerability Scan Report — `mycred` v3.2.1

- Generated: 2026-07-22 09:47:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5e78203a5a1b4a49db5686aa3cc0c2f10461fa68105684ff90edff0806e97bf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 18 |
| ⚫ likely_false_positive | 53 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/classes/class.query-log.php:1185` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.query-log.php
+++ b/includes/classes/class.query-log.php
@@ -1185 +1185 @@
+					// FIX: esc_html( $_GET['ref'] )   /* or esc_attr / wp_kses_post depending on context */
 					if ( isset( $_GET['ref'] ) && $_GET['ref'] == $ref_id ) echo ' selected="selected"';
```

### 🟠 XSS — `includes/classes/class.query-log.php:1201` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.query-log.php
+++ b/includes/classes/class.query-log.php
@@ -1201 +1201 @@
+					// FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
 					if ( ! isset( $_GET['order'] ) && $value == 'DESC' ) echo ' selected="selected"';
```

### 🟠 XSS — `includes/classes/class.query-log.php:1202` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.query-log.php
+++ b/includes/classes/class.query-log.php
@@ -1202 +1202 @@
+					// FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
 					elseif ( isset( $_GET['order'] ) && $_GET['order'] == $value ) echo ' selected="selected"';
```

### 🟠 XSS — `includes/classes/class.query-log.php:1992` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.query-log.php
+++ b/includes/classes/class.query-log.php
@@ -1992 +1992 @@
+					// FIX: esc_html( $_GET['show'] )   /* or esc_attr / wp_kses_post depending on context */
 					if ( isset( $_GET['show'] ) && $_GET['show'] == $sorting_id ) echo ' class="current"';
```

### 🟠 XSS — `includes/classes/class.query-log.php:1993` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.query-log.php
+++ b/includes/classes/class.query-log.php
@@ -1993 +1993 @@
+					// FIX: esc_html( $_GET['show'] )   /* or esc_attr / wp_kses_post depending on context */
 					elseif ( ! isset( $_GET['show'] ) && $sorting_id == '' ) echo ' class="current"';
```

### 🟡 DESERIALIZE — `addons/buy-creds/modules/buycred-module-core.php:1183` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-core.php
+++ b/addons/buy-creds/modules/buycred-module-core.php
@@ -1183 +1183 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data     = maybe_unserialize( $log_entry->data );
```

### 🟡 DESERIALIZE — `addons/buy-creds/modules/buycred-module-core.php:1212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-core.php
+++ b/addons/buy-creds/modules/buycred-module-core.php
@@ -1212 +1212 @@
+// FIX: json_decode($saved_data) OR unserialize($saved_data, ['allowed_classes' => false])
 $saved_data     = maybe_unserialize( $log_entry->data );
```

### 🟡 SQLI — `modules/mycred-module-settings.php:103` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/mycred-module-settings.php
+++ b/modules/mycred-module-settings.php
@@ -103 +103 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_rows )   /* never interpolate raw */
 $total_rows = $wpdb->get_var( "SELECT COUNT(*) FROM {$mycred_log_table} WHERE ctype = '{$type}';" );
```

### 🔵 XSS — `addons/badge-plus/includes/badge-plus-module-class.php:409` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/addons/badge-plus/includes/badge-plus-module-class.php
+++ b/addons/badge-plus/includes/badge-plus-module-class.php
@@ -409 +409 @@
+            // FIX: esc_html( $is_sequential )   /* or esc_attr / wp_kses_post depending on context */
             <ul class="mycred-sortable <?php echo $is_sequential ? 'sequence' : ''; ?>" id="mycred-rank-requirements-list">
```

### 🔵 XSS — `addons/gateway/event-booking/mycred-eventsmanager.php:305` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/addons/gateway/event-booking/mycred-eventsmanager.php
+++ b/addons/gateway/event-booking/mycred-eventsmanager.php
@@ -305 +305 @@
+			// FIX: esc_html( $_POST['booking_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! isset( $_POST['booking_id'] ) || ! is_user_logged_in() ) die( 'ERROR_1' );
```

### 🔵 XSS — `addons/rank-plus/includes/mycred-rank-plus-module.php:365` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/addons/rank-plus/includes/mycred-rank-plus-module.php
+++ b/addons/rank-plus/includes/mycred-rank-plus-module.php
@@ -365 +365 @@
+				// FIX: esc_html( $is_sequential )   /* or esc_attr / wp_kses_post depending on context */
 				<ul class="mycred-sortable <?php echo $is_sequential ? 'sequence' : ''; ?>" id="mycred-rank-requirements-list">
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/mycred-module-hooks.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-hook-order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_hook_activation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/mycred-module-hooks.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-save-hook`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_hook_prefs() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/mycred-module-log.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-delete-log-entry`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax action_delete_log_entry() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/mycred-module-log.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-update-log-entry`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax action_update_log_entry() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/mycred-module-management.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-admin-editor`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_editor_balance_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/mycred-module-settings.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-action-empty-log`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax action_empty_log() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/mycred-module-settings.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-action-reset-accounts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax action_reset_balance() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/mycred-module-settings.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-action-max-decimals`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax action_update_log_cred_format() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/hooks/mycred-hook-link-clicks.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-click-points`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_call_link_points() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/hooks/mycred-hook-view-content-specific-author.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mycred_specific_posts_for_users_author`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler mycred_specific_posts_for_users_author() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/hooks/mycred-hook-view-content-specific.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mycred_specific_posts_for_users`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. unauth-ajax handler mycred_specific_posts_for_users() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/hooks/external/mycred-hook-wp-polls.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:polls`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax vote_poll() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ranks/myCRED-addon-ranks.php:137` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-calc-totals`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax calculate_totals() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ranks/myCRED-addon-ranks.php:158` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-action-delete-ranks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax action_delete_ranks() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/sell-content/myCRED-addon-sell-content.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred_ajax_update_sell_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_update_sell_count() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/gateway/event-booking/mycred-eventsmanager.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-pay-em-booking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax process_payment() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/badge-editor/includes/class-mycred-badge-editor.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mbe-subscribe`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler subscribe() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mbe-security-token'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/badge-editor/includes/class-mycred-badge-editor.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mbe-subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax subscribe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `addons/buy-creds/gateways/bitpay.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/gateways/bitpay.php
+++ b/addons/buy-creds/gateways/bitpay.php
@@ -48 +48 @@
+			// FIX: use an allowlist; validate_file($post) and restrict to a known base dir
 			$post = file_get_contents( "php://input" );
```

### ⚫ LFI — `includes/mycred-remote.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/mycred-remote.php
+++ b/includes/mycred-remote.php
@@ -110 +110 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body         = file_get_contents( "php://input" );
```

### ⚫ SSRF — `addons/badge-editor/includes/class-mycred-badge-editor.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/badge-editor/includes/class-mycred-badge-editor.php
+++ b/addons/badge-editor/includes/class-mycred-badge-editor.php
@@ -182 +182 @@
+// FIX: wp_http_validate_url( $apiResponse ) + host allowlist before the request
 $apiResponse = wp_remote_get( $url, $args );
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### ⚫ SSRF — `addons/buy-creds/gateways/bitpay.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/gateways/bitpay.php
+++ b/addons/buy-creds/gateways/bitpay.php
@@ -65 +65 @@
+// FIX: wp_http_validate_url( $host ) + host allowlist before the request
 wp_remote_get( 'https://'.$host.'/invoices/'.$id.'?token='.$this->prefs['api_token'],
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25419 +25419 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `addons/badges/myCRED-addon-badges.php:958` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/badges/myCRED-addon-badges.php
+++ b/addons/badges/myCRED-addon-badges.php
@@ -958 +958 @@
+                // FIX: esc_html( $manual_badge )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="button" id="mycred-assign-badge-connections"<?php if ( $manual_badge || $post->post_status != 'publish' ) echo ' disabled="disabled"'; ?> value="<?php esc_attr_e( 'Assign Badge', 'mycred' ); ?>" class="button button-secondary mycred-badge-action-button" data-action="mycred-assign-badge" data-token="<?php echo esc_attr( wp_create_nonce( 'mycred-assign-badge' ) ); ?>" />
```

### ⚫ XSS — `addons/badges/myCRED-addon-badges.php:959` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/badges/myCRED-addon-badges.php
+++ b/addons/badges/myCRED-addon-badges.php
@@ -959 +959 @@
+                // FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="button" id="mycred-remove-badge-connections"<?php if ( $post->post_status != 'publish' ) echo ' disabled="disabled"'; ?> value="<?php esc_attr_e( 'Remove Connections', 'mycred' ); ?>" class="button button-secondary mycred-badge-action-button" data-action="mycred-remove-connections" data-token="<?php echo esc_attr( wp_create_nonce( 'mycred-remove-badge-connection' ) ); ?>" />
```

### ⚫ XSS — `addons/badges/myCRED-addon-badges.php:975` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/badges/myCRED-addon-badges.php
+++ b/addons/badges/myCRED-addon-badges.php
@@ -975 +975 @@
+                                    // FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
                                     badge_id : <?php echo absint( $post->ID ); ?>
```

### ⚫ XSS — `addons/badges/myCRED-addon-badges.php:2106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/badges/myCRED-addon-badges.php
+++ b/addons/badges/myCRED-addon-badges.php
@@ -2106 +2106 @@
+                // FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
                 <meta property="og:description" content="<?php echo esc_attr( $post->post_content );?>">
```

### ⚫ XSS — `addons/buy-creds/modules/buycred-module-core.php:1045` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-core.php
+++ b/addons/buy-creds/modules/buycred-module-core.php
@@ -1045 +1045 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( sanitize_key( wp_unslash( $_GET['page'] ) ) ); ?>" />
```

### ⚫ XSS — `addons/buy-creds/modules/buycred-module-core.php:1052` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-core.php
+++ b/addons/buy-creds/modules/buycred-module-core.php
@@ -1052 +1052 @@
+				// FIX: esc_html( $_GET['ref'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="show" value="' . esc_attr( sanitize_key( wp_unslash( $_GET['ref'] ) ) ) . '" />';
```

### ⚫ XSS — `addons/buy-creds/modules/buycred-module-core.php:1055` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-core.php
+++ b/addons/buy-creds/modules/buycred-module-core.php
@@ -1055 +1055 @@
+				// FIX: esc_html( $_GET['show'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="show" value="' . esc_attr( sanitize_key( wp_unslash( $_GET['show'] ) ) ) . '" />';
```

### ⚫ XSS — `addons/buy-creds/modules/buycred-module-pending.php:651` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-pending.php
+++ b/addons/buy-creds/modules/buycred-module-pending.php
@@ -651 +651 @@
+									// FIX: esc_html( $pending_payment )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr($pending_payment->point_type); ?>" />
```

### ⚫ XSS — `addons/buy-creds/modules/buycred-module-pending.php:709` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-pending.php
+++ b/addons/buy-creds/modules/buycred-module-pending.php
@@ -709 +709 @@
+								// FIX: esc_html( $mycred )   /* or esc_attr / wp_kses_post depending on context */
 								value="<?php echo esc_attr($mycred->number($pending_payment->amount)); ?>" />
```

### ⚫ XSS — `addons/buy-creds/modules/buycred-module-pending.php:716` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-pending.php
+++ b/addons/buy-creds/modules/buycred-module-pending.php
@@ -716 +716 @@
+								// FIX: esc_html( $pending_payment )   /* or esc_attr / wp_kses_post depending on context */
 								class="form-control" value="<?php echo esc_attr($pending_payment->cost); ?>" />
```

### ⚫ XSS — `addons/buy-creds/modules/buycred-module-pending.php:723` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/buy-creds/modules/buycred-module-pending.php
+++ b/addons/buy-creds/modules/buycred-module-pending.php
@@ -723 +723 @@
+								// FIX: esc_html( $pending_payment )   /* or esc_attr / wp_kses_post depending on context */
 								class="form-control" value="<?php echo esc_attr($pending_payment->currency); ?>" />
```

### ⚫ XSS — `addons/cash-creds/modules/cashcred-module-withdrawal.php:1094` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/cash-creds/modules/cashcred-module-withdrawal.php
+++ b/addons/cash-creds/modules/cashcred-module-withdrawal.php
@@ -1094 +1094 @@
+					// FIX: esc_html( $mycred )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr($mycred->number($pending_payment->points)); ?>" />
```

### ⚫ XSS — `addons/cash-creds/modules/cashcred-module-withdrawal.php:1114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/cash-creds/modules/cashcred-module-withdrawal.php
+++ b/addons/cash-creds/modules/cashcred-module-withdrawal.php
@@ -1114 +1114 @@
+					// FIX: esc_html( $pending_payment )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr($pending_payment->cost); ?>" />
```

### ⚫ XSS — `addons/cash-creds/modules/cashcred-module-withdrawal.php:1121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/cash-creds/modules/cashcred-module-withdrawal.php
+++ b/addons/cash-creds/modules/cashcred-module-withdrawal.php
@@ -1121 +1121 @@
+					// FIX: esc_html( $pending_payment )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr($pending_payment->currency); ?>" />
```

### ⚫ XSS — `addons/email-notices/myCRED-addon-email-notices.php:620` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/email-notices/myCRED-addon-email-notices.php
+++ b/addons/email-notices/myCRED-addon-email-notices.php
@@ -620 +620 @@
+				// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 				<label for="mycred-email-instance"<?php if ( $post->post_status == 'publish' && empty( $trigger ) ) echo ' style="color:red;font-weight:bold;"'; ?>><?php esc_html_e( 'Send this email notice when...', 'mycred' ); ?></label>
```

### ⚫ XSS — `addons/gateway/event-booking/mycred-eventespresso3.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/gateway/event-booking/mycred-eventespresso3.php
+++ b/addons/gateway/event-booking/mycred-eventespresso3.php
@@ -453 +453 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" action="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; ?>#mycred-gate">
```

### ⚫ XSS — `addons/ranks/myCRED-addon-ranks.php:2090` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/ranks/myCRED-addon-ranks.php
+++ b/addons/ranks/myCRED-addon-ranks.php
@@ -2090 +2090 @@
+			// FIX: esc_html( $_GET['ctype'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="ctype" value="<?php echo esc_attr( $_GET['ctype'] );?>">
```

### ⚫ XSS — `includes/classes/class.query-log.php:1214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.query-log.php
+++ b/includes/classes/class.query-log.php
@@ -1214 +1214 @@
+				// FIX: esc_html( $_GET['user'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="text" class="form-control" name="user" id="myCRED-user-filter" size="22" placeholder="' . esc_attr__( 'User ID, Username, Email or Nicename', 'mycred' ) . '" title="' . esc_attr__( 'User ID, Username, Email or Nicename', 'mycred' ) . '" value="' . ( ( isset( $_GET['user'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['user'] ) ) ) : '' ) . '" /> ';
```

### ⚫ HEADER_INJECTION — `includes/hooks/mycred-hook-referrals.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/hooks/mycred-hook-referrals.php
+++ b/includes/hooks/mycred-hook-referrals.php
@@ -343 +343 @@
+						// FIX: strip CR/LF and sanitize before header( $this )
 						setcookie( 'mycred_ref' . $this->mycred_type, sanitize_text_field( wp_unslash( $_GET[ $this->ref_key ] ) ), apply_filters( 'mycred_affiliate_cookie', ( time()+3600*24 ), false, $this ), COOKIEPATH, COOKIE_DOMAIN );
```

### ⚫ HEADER_INJECTION — `includes/hooks/mycred-hook-referrals.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/hooks/mycred-hook-referrals.php
+++ b/includes/hooks/mycred-hook-referrals.php
@@ -346 +346 @@
+							// FIX: strip CR/LF and sanitize before header( $this )
 							setcookie( 'signup_ref' . $this->mycred_type, sanitize_text_field( wp_unslash( $_GET[ $this->ref_key ] ) ), apply_filters( 'mycred_affiliate_cookie', ( time()+3600*24 ), true, $this ), COOKIEPATH, COOKIE_DOMAIN );
```

### ⚫ XSS — `includes/mycred-tools-bulk-assign.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-bulk-assign.php
+++ b/includes/mycred-tools-bulk-assign.php
@@ -80 +80 @@
+            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url( admin_url('admin.php?page=mycred-tools') ); ?>" class="<?php echo ( isset( $_GET['page'] ) && $_GET['page'] == 'mycred-tools' && ! isset( $_GET['bulk-assign'] ) ) ? 'mycred-tools-selected' : 'button'; ?>"><?php esc_html_e( 'Points','mycred' ); ?></a>
```

### ⚫ XSS — `includes/mycred-tools-bulk-assign.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-bulk-assign.php
+++ b/includes/mycred-tools-bulk-assign.php
@@ -86 +86 @@
+                // FIX: esc_html( $bulk_badge )   /* or esc_attr / wp_kses_post depending on context */
                 echo ' <a href="' . esc_url( $bulk_badge ) . '" class="' . esc_attr( $current ) . '"> Badges</a>';
```

### ⚫ XSS — `includes/mycred-tools-bulk-assign.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-bulk-assign.php
+++ b/includes/mycred-tools-bulk-assign.php
@@ -92 +92 @@
+                // FIX: esc_html( $bulk_rank )   /* or esc_attr / wp_kses_post depending on context */
                 echo ' <a href="' . esc_url( $bulk_rank ) . '" class="' . esc_attr( $current ) . '">Ranks</a>';
```

### ⚫ XSS — `includes/mycred-tools-bulk-assign.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-bulk-assign.php
+++ b/includes/mycred-tools-bulk-assign.php
@@ -96 +96 @@
+            // FIX: esc_html( $_GET['bulk-assign'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" class="request-tab" value="<?php echo isset( $_GET['bulk-assign'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['bulk-assign'] ) ) ) : esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ); ?>" />
```

### ⚫ XSS — `includes/mycred-tools-import-export.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-import-export.php
+++ b/includes/mycred-tools-import-export.php
@@ -49 +49 @@
+            // FIX: esc_html( $_GET['import'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo isset( $_GET['import'] ) ? esc_url( $import_point ) : esc_url( $export_points ); ?>" class="<?php echo ( ( isset( $_GET['import'] ) && $_GET['import'] == 'import-points' ) || ( isset( $_GET['export'] ) && $_GET['export'] == 'export-points' ) )? 'mycred-tools-selected' : 'button'; ?>"><?php esc_html_e( 'Points','mycred' ); ?></a>
```

### ⚫ XSS — `includes/mycred-tools-import-export.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-import-export.php
+++ b/includes/mycred-tools-import-export.php
@@ -56 +56 @@
+                // FIX: esc_html( $badges )   /* or esc_attr / wp_kses_post depending on context */
                 echo ' <a href="' . esc_url( $badges ) . '" class="' . esc_attr( $current ) . '"> Badges</a>';
```

### ⚫ XSS — `includes/mycred-tools-import-export.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-import-export.php
+++ b/includes/mycred-tools-import-export.php
@@ -63 +63 @@
+                // FIX: esc_html( $ranks )   /* or esc_attr / wp_kses_post depending on context */
                 echo ' <a href="' . esc_url( $ranks ) . '" class="' . esc_attr( $current ) . '">Ranks</a>';
```

### ⚫ XSS — `includes/mycred-tools-import-export.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-import-export.php
+++ b/includes/mycred-tools-import-export.php
@@ -67 +67 @@
+            // FIX: esc_html( $_GET['import'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo isset( $_GET['import'] ) ? esc_url( $import_setup ) : esc_url( $export_setup ); ?>" class="<?php echo ( ( isset( $_GET['import'] ) && $_GET['import'] == 'import-setup' ) || ( isset( $_GET['export'] ) && $_GET['export'] == 'export-setup' ) ) ? 'mycred-tools-selected' : 'button'; ?>"><?php esc_html_e( 'Setup','mycred' ); ?></a>
```

### ⚫ XSS — `includes/mycred-tools-import-export.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-import-export.php
+++ b/includes/mycred-tools-import-export.php
@@ -69 +69 @@
+            // FIX: esc_html( $_GET['import'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" class="request-tab" value="<?php echo isset ($_GET['import'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['import'] ) ) ) : esc_attr( sanitize_text_field( wp_unslash( $_GET['export'] ) ) ); ?>" />
```

### ⚫ XSS — `includes/mycred-tools-setup-import-export.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-setup-import-export.php
+++ b/includes/mycred-tools-setup-import-export.php
@@ -15 +15 @@
+        // FIX: esc_html( $_GET['import'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" class="request-tab" value="<?php echo isset( $_GET['import'] ) ? sanitize_key( $_GET['import'] ) : '';?>" />
```

### ⚫ XSS — `includes/mycred-tools-setup-import-export.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools-setup-import-export.php
+++ b/includes/mycred-tools-setup-import-export.php
@@ -42 +42 @@
+        // FIX: esc_html( $_GET['export'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" class="request-tab" value="<?php echo isset( $_GET['export'] ) ? sanitize_key( $_GET['export'] ) : '';?>" />
```

### ⚫ XSS — `includes/mycred-tools.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools.php
+++ b/includes/mycred-tools.php
@@ -123 +123 @@
+						// FIX: esc_html( $_GET['import'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( admin_url('admin.php?page=mycred-tools') ) ?>" class="<?php echo ( !isset( $_GET['import'] ) && !isset( $_GET['export'] ) ) ? 'current' : ''; ?>">Bulk Assign</a>|
```

### ⚫ XSS — `includes/mycred-tools.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools.php
+++ b/includes/mycred-tools.php
@@ -126 +126 @@
+						// FIX: esc_html( $import )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( $import ) ?>" class="<?php echo ( isset( $_GET['import'] ) && in_array( $_GET['import'], $import_page ) ) ? 'current' : ''; ?>">Import</a>
```

### ⚫ XSS — `includes/mycred-tools.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mycred-tools.php
+++ b/includes/mycred-tools.php
@@ -129 +129 @@
+						// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( $export ) ?>" class="<?php echo ( isset( $_GET['export'] ) && in_array( $_GET['export'], $export_page ) ) ? 'current' : ''; ?>">Export</a>
```

### ⚫ XSS — `modules/mycred-module-log.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/mycred-module-log.php
+++ b/modules/mycred-module-log.php
@@ -402 +402 @@
+				// FIX: esc_html( $_GET['deleted'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="message" class="updated notice is-dismissible"><p>' . esc_html( sprintf( _n( '1 Entry Deleted', '%d Entries Deleted', absint( $_GET['deleted'] ), 'mycred' ), absint( $_GET['deleted'] ) ) ) . '</p><button type="button" class="notice-dismiss"></button></div>';
```

### ⚫ XSS — `modules/mycred-module-log.php:680` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/mycred-module-log.php
+++ b/modules/mycred-module-log.php
@@ -680 +680 @@
+				// FIX: esc_html( $_GET['ref'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="show" value="' . esc_attr( sanitize_key( $_GET['ref'] ) ) . '" />';
```

### ⚫ XSS — `modules/mycred-module-log.php:683` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/mycred-module-log.php
+++ b/modules/mycred-module-log.php
@@ -683 +683 @@
+				// FIX: esc_html( $_GET['show'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="show" value="' . esc_attr( sanitize_key( $_GET['show'] ) ) . '" />';
```

### ⚫ XSS — `modules/mycred-module-log.php:783` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/mycred-module-log.php
+++ b/modules/mycred-module-log.php
@@ -783 +783 @@
+				// FIX: esc_html( $_GET['show'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="show" value="' . esc_attr( sanitize_key( $_GET['show'] ) ) . '" />';
```

---

```
======================================
Round Summary

Target:          mycred
Version:         3.2.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 53
Root Cause:      if ( isset( $_GET['ref'] ) && $_GET['ref'] == $ref_id ) echo ' selected="selecte
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
