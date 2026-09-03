# Vulnerability Scan Report — `wp-event-solution` v4.1.23

- Generated: 2026-09-03 09:58:49Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fef1efaa7f81139ee4da014e74e163601eb3400c23ab67884f08b1f176289199`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 14 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 29 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `core/event/Api/EventController.php:1364` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/event/Api/EventController.php
+++ b/core/event/Api/EventController.php
@@ -1364 +1364 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $updated = update_option( 'page_on_front', $event_id );
```

### 🟡 XSS — `core/calendar/iCalender/download-ics.php:57` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/calendar/iCalender/download-ics.php
+++ b/core/calendar/iCalender/download-ics.php
@@ -57 +57 @@
+// FIX: esc_html( $ics )   /* or esc_attr / wp_kses_post depending on context */
 echo $ics; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Raw iCalendar format output sent with text/calendar headers; HTML escaping would corrupt the .ics file.
```

### 🟢 OPTIONS_WRITE — `core/event/Api/EventController.php:1359` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/event/Api/EventController.php
+++ b/core/event/Api/EventController.php
@@ -1359 +1359 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = update_option( 'page_on_front', 0 );
```

### 🟢 PRIVILEGE_ESCALATION — `core/speaker/user-model.php:677` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [interprocedural (param $args)]: taint reaches add_role

**Suggested fix (diff):**

```diff
--- a/core/speaker/user-model.php
+++ b/core/speaker/user-model.php
@@ -677 +677 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user->add_role($role);
```

### 🟢 PRIVILEGE_ESCALATION — `core/speaker/user-model.php:683` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [interprocedural (param $args)]: taint reaches add_role

**Suggested fix (diff):**

```diff
--- a/core/speaker/user-model.php
+++ b/core/speaker/user-model.php
@@ -683 +683 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user->add_role($role);
```

### 🟢 PRIVILEGE_ESCALATION — `core/speaker/user-model.php:687` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [interprocedural (param $args)]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/core/speaker/user-model.php
+++ b/core/speaker/user-model.php
@@ -687 +687 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user_id = wp_update_user( $user_data );
```

### 🟢 OPTIONS_WRITE — `utils/helper.php:639` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/utils/helper.php
+++ b/utils/helper.php
@@ -639 +639 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::$settings_key, $all_settings);
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/event/DependencyControls.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:etn_event_ajax_get_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler etn_event_ajax_get_data() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['etn_event_ajax'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/notice.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:etn_notices`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/event/event-pro-organizers.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=image_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/event/parts/event-details-parts.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=image_id)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `base/post-model.php:358` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/Order/OrderTicket.php:387` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=pending_seats, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/PreviewPlaceholder/PreviewPlaceholder.php:185` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/woocommerce/hooks.php:2207` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_etn_seat_unique_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `utils/notice/Notice.php:379` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `utils/notice/Notice.php:382` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `utils/notice/Notice.php:385` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `core/event/api.php:737` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in get_seat_plan_details - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `utils/rating/Rating.php:262` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler never_show_message is [ANY-LOGGED-IN? | CRITICAL] with guard=wpmet_rating and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `utils/rating/Rating.php:327` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ask_me_later_message is [ANY-LOGGED-IN? | CRITICAL] with guard=wpmet_rating and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `utils/notice.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss is [NO-GUARD | HIGH] with guard=wp_ajax_etn_notices and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `utils/notice/Notice.php:371` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_ajax_call is [PUBLIC | HIGH] with guard=wpmet-notices and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/event/purchase-form/template/form-template.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/event/purchase-form/template/form-template.php
+++ b/templates/event/purchase-form/template/form-template.php
@@ -32 +32 @@
+    // FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
     <input name="specific_lang" type="hidden" value="<?php echo isset( $_GET['lang'] ) ? esc_html( sanitize_text_field( wp_unslash( $_GET['lang'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- lang param for WPML/Polylang multilingual ticket forms; passed through esc_html() for output. ?>" />
```

### ⚫ XSS — `templates/event/purchase-form/template/variable-ticket-form-template.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/event/purchase-form/template/variable-ticket-form-template.php
+++ b/templates/event/purchase-form/template/variable-ticket-form-template.php
@@ -42 +42 @@
+			// FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
 			value="<?php echo isset( $_GET['lang'] ) ? esc_html( sanitize_text_field( wp_unslash( $_GET['lang'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- lang param for WPML/Polylang multilingual ticket forms; output escaped via esc_html(). ?>"/>
```

---

```
======================================
Round Summary

Target:          wp-event-solution
Version:         4.1.23
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      23  FalsePositives(x-verified): 2
Root Cause:      $updated = update_option( 'page_on_front', $event_id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
