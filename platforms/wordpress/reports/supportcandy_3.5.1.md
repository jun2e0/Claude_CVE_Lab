# Vulnerability Scan Report — `supportcandy` v3.5.1

- Generated: 2026-08-03 10:18:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7cf4f350108505dfa95196a94131f1a697653a469c8cfd713a5b16b3d5de0deb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 9 |
| 🟢 likely_true_positive_dataflow | 79 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `deactivation-feedback/class-psm-dfr-ajax.php:65` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/deactivation-feedback/class-psm-dfr-ajax.php
+++ b/deactivation-feedback/class-psm-dfr-ajax.php
@@ -65 +65 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SQLI — `includes/admin/agent-settings/class-wpsc-agent-leaves.php:178` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/agent-settings/class-wpsc-agent-leaves.php
+++ b/includes/admin/agent-settings/class-wpsc-agent-leaves.php
@@ -178 +178 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql );
```

### 🟡 SQLI — `includes/admin/agent-settings/class-wpsc-agent-leaves.php:351` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/agent-settings/class-wpsc-agent-leaves.php
+++ b/includes/admin/agent-settings/class-wpsc-agent-leaves.php
@@ -351 +351 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( $sql );
```

### 🟡 SQLI — `includes/admin/agent-settings/class-wpsc-agent-leaves.php:358` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/agent-settings/class-wpsc-agent-leaves.php
+++ b/includes/admin/agent-settings/class-wpsc-agent-leaves.php
@@ -358 +358 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( $sql );
```

### 🟡 SSRF — `includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php:359` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php
+++ b/includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php
@@ -359 +359 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php:392` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php
+++ b/includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php
@@ -392 +392 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php:423` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php
+++ b/includes/admin/settings/miscellaneous-settings/class-wpsc-ms-recaptcha.php
@@ -423 +423 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SQLI — `includes/admin/tickets/class-wpsc-current-agent-profile.php:831` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tickets/class-wpsc-current-agent-profile.php
+++ b/includes/admin/tickets/class-wpsc-current-agent-profile.php
@@ -831 +831 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( "DELETE FROM {$wpdb->prefix}psmsc_holidays WHERE agent=" . $current_user->agent->id . ' AND DAYOFMONTH(holiday)=' . $date->format( 'd' ) . ' AND MONTH(holiday)=' . $date->format( 'm' ) . ' AND is_recurring=1' );
```

### 🟡 SQLI — `includes/models/class-wpsc-holiday.php:596` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-holiday.php
+++ b/includes/models/class-wpsc-holiday.php
@@ -596 +596 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( "DELETE FROM {$wpdb->prefix}psmsc_holidays WHERE agent=0 AND DAYOFMONTH(holiday)=" . $date->format( 'd' ) . ' AND MONTH(holiday)=' . $date->format( 'm' ) . ' AND is_recurring=1' );
```

### 🟢 PATH_TRAVERSAL — `includes/admin/ai-assistant/admin/class-wpsc-ps-ai-functions.php:453` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $files)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-assistant/admin/class-wpsc-ps-ai-functions.php
+++ b/includes/admin/ai-assistant/admin/class-wpsc-ps-ai-functions.php
@@ -453 +453 @@
+// FIX: sanitize_file_name( basename( $copied ) ) + base-dir containment check
 $copied = copy( $tmp_name, $file_path );
```

### 🟢 FILE_UPLOAD — `includes/admin/ai-assistant/admin/class-wpsc-ps-ai-functions.php:455` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-assistant/admin/class-wpsc-ps-ai-functions.php
+++ b/includes/admin/ai-assistant/admin/class-wpsc-ps-ai-functions.php
@@ -455 +455 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( ! $copied && ! move_uploaded_file( $tmp_name, $file_path ) ) {
```

### 🟢 SQLI — `includes/admin/ai-assistant/models/class-wpsc-ps-ai-logs.php:342` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-assistant/models/class-wpsc-ps-ai-logs.php
+++ b/includes/admin/ai-assistant/models/class-wpsc-ps-ai-logs.php
@@ -342 +342 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results     = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/ai-assistant/models/class-wpsc-ps-ai-logs.php:346` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-assistant/models/class-wpsc-ps-ai-logs.php
+++ b/includes/admin/ai-assistant/models/class-wpsc-ps-ai-logs.php
@@ -346 +346 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/admin/ai-assistant/models/class-wpsc-rag-training-file.php:364` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-assistant/models/class-wpsc-rag-training-file.php
+++ b/includes/admin/ai-assistant/models/class-wpsc-rag-training-file.php
@@ -364 +364 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/ai-assistant/models/class-wpsc-rag-training-file.php:368` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-assistant/models/class-wpsc-rag-training-file.php
+++ b/includes/admin/ai-assistant/models/class-wpsc-rag-training-file.php
@@ -368 +368 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/admin/ai-chatbot/models/class-wpsc-acb-messages.php:327` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-chatbot/models/class-wpsc-acb-messages.php
+++ b/includes/admin/ai-chatbot/models/class-wpsc-acb-messages.php
@@ -327 +327 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results     = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/ai-chatbot/models/class-wpsc-acb-messages.php:331` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-chatbot/models/class-wpsc-acb-messages.php
+++ b/includes/admin/ai-chatbot/models/class-wpsc-acb-messages.php
@@ -331 +331 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/admin/ai-chatbot/models/class-wpsc-acb-sessions.php:414` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-chatbot/models/class-wpsc-acb-sessions.php
+++ b/includes/admin/ai-chatbot/models/class-wpsc-acb-sessions.php
@@ -414 +414 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results     = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/ai-chatbot/models/class-wpsc-acb-sessions.php:418` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-chatbot/models/class-wpsc-acb-sessions.php
+++ b/includes/admin/ai-chatbot/models/class-wpsc-acb-sessions.php
@@ -418 +418 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 OPTIONS_WRITE — `includes/class-wpsc-translations.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $str); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-wpsc-translations.php
+++ b/includes/class-wpsc-translations.php
@@ -81 +81 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $strings );
```

### 🟢 OPTIONS_WRITE — `includes/class-wpsc-translations.php:102` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-wpsc-translations.php
+++ b/includes/class-wpsc-translations.php
@@ -102 +102 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $strings );
```

### 🟢 SQLI — `includes/models/class-wpsc-agent.php:381` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-agent.php
+++ b/includes/models/class-wpsc-agent.php
@@ -381 +381 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-agent.php:385` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-agent.php
+++ b/includes/models/class-wpsc-agent.php
@@ -385 +385 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $join . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-archive-thread.php:395` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-archive-thread.php
+++ b/includes/models/class-wpsc-archive-thread.php
@@ -395 +395 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-archive-thread.php:399` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-archive-thread.php
+++ b/includes/models/class-wpsc-archive-thread.php
@@ -399 +399 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-archive-ticket.php:383` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-archive-ticket.php
+++ b/includes/models/class-wpsc-archive-ticket.php
@@ -383 +383 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-archive-ticket.php:387` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-archive-ticket.php
+++ b/includes/models/class-wpsc-archive-ticket.php
@@ -387 +387 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $joins . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-attachment.php:417` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-attachment.php
+++ b/includes/models/class-wpsc-attachment.php
@@ -417 +417 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-attachment.php:421` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-attachment.php
+++ b/includes/models/class-wpsc-attachment.php
@@ -421 +421 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-background-email.php:339` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-background-email.php
+++ b/includes/models/class-wpsc-background-email.php
@@ -339 +339 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results     = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-background-email.php:343` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-background-email.php
+++ b/includes/models/class-wpsc-background-email.php
@@ -343 +343 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-category.php:357` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-category.php
+++ b/includes/models/class-wpsc-category.php
@@ -357 +357 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results     = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-category.php:361` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-category.php
+++ b/includes/models/class-wpsc-category.php
@@ -361 +361 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-custom-field.php:569` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-custom-field.php
+++ b/includes/models/class-wpsc-custom-field.php
@@ -569 +569 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results     = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-custom-field.php:573` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-custom-field.php
+++ b/includes/models/class-wpsc-custom-field.php
@@ -573 +573 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-customer.php:360` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-customer.php
+++ b/includes/models/class-wpsc-customer.php
@@ -360 +360 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results     = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-customer.php:364` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-customer.php
+++ b/includes/models/class-wpsc-customer.php
@@ -364 +364 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $join . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-email-otp.php:277` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-email-otp.php
+++ b/includes/models/class-wpsc-email-otp.php
@@ -277 +277 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-email-otp.php:281` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-email-otp.php
+++ b/includes/models/class-wpsc-email-otp.php
@@ -281 +281 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-holiday.php:288` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-holiday.php
+++ b/includes/models/class-wpsc-holiday.php
@@ -288 +288 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-holiday.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-holiday.php
+++ b/includes/models/class-wpsc-holiday.php
@@ -292 +292 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-log.php:316` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-log.php
+++ b/includes/models/class-wpsc-log.php
@@ -316 +316 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-log.php:320` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-log.php
+++ b/includes/models/class-wpsc-log.php
@@ -320 +320 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-option.php:369` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-option.php
+++ b/includes/models/class-wpsc-option.php
@@ -369 +369 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-option.php:373` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-option.php
+++ b/includes/models/class-wpsc-option.php
@@ -373 +373 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-priority.php:367` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-priority.php
+++ b/includes/models/class-wpsc-priority.php
@@ -367 +367 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-priority.php:371` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-priority.php
+++ b/includes/models/class-wpsc-priority.php
@@ -371 +371 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-scheduled-task.php:327` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-scheduled-task.php
+++ b/includes/models/class-wpsc-scheduled-task.php
@@ -327 +327 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-scheduled-task.php:331` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-scheduled-task.php
+++ b/includes/models/class-wpsc-scheduled-task.php
@@ -331 +331 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-status.php:367` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-status.php
+++ b/includes/models/class-wpsc-status.php
@@ -367 +367 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-status.php:371` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-status.php
+++ b/includes/models/class-wpsc-status.php
@@ -371 +371 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-thread.php:395` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-thread.php
+++ b/includes/models/class-wpsc-thread.php
@@ -395 +395 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-thread.php:399` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-thread.php
+++ b/includes/models/class-wpsc-thread.php
@@ -399 +399 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-ticket-tags.php:352` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-ticket-tags.php
+++ b/includes/models/class-wpsc-ticket-tags.php
@@ -352 +352 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-ticket-tags.php:356` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-ticket-tags.php
+++ b/includes/models/class-wpsc-ticket-tags.php
@@ -356 +356 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-ticket.php:384` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-ticket.php
+++ b/includes/models/class-wpsc-ticket.php
@@ -384 +384 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-ticket.php:388` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-ticket.php
+++ b/includes/models/class-wpsc-ticket.php
@@ -388 +388 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $joins . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-wh-exception.php:300` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-wh-exception.php
+++ b/includes/models/class-wpsc-wh-exception.php
@@ -300 +300 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-wh-exception.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-wh-exception.php
+++ b/includes/models/class-wpsc-wh-exception.php
@@ -304 +304 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 SQLI — `includes/models/class-wpsc-working-hour.php:260` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-working-hour.php
+++ b/includes/models/class-wpsc-working-hour.php
@@ -260 +260 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-wpsc-working-hour.php:264` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filter)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-working-hour.php
+++ b/includes/models/class-wpsc-working-hour.php
@@ -264 +264 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql . $where );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:998` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -998 +998 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:1040` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -1040 +1040 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:1084` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -1084 +1084 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:1573` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -1573 +1573 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:1606` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -1606 +1606 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:2240` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -2240 +2240 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:2438` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -2438 +2438 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:2476` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -2476 +2476 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:2508` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -2508 +2508 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:2752` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -2752 +2752 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:2841` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -2841 +2841 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:2939` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -2939 +2939 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v1.php:3275` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v1.php
+++ b/upgrade/class-wpsc-upgrade-db-v1.php
@@ -3275 +3275 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:1138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -1138 +1138 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:1180` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -1180 +1180 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:1223` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -1223 +1223 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:2613` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -2613 +2613 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:2844` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -2844 +2844 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:2882` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -2882 +2882 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:2914` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -2914 +2914 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:3130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -3130 +3130 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:3219` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -3219 +3219 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:3322` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -3322 +3322 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:3612` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -3612 +3612 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:3750` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -3750 +3750 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:4248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -4248 +4248 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🟢 OPTIONS_WRITE — `upgrade/class-wpsc-upgrade-db-v2.php:4546` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/upgrade/class-wpsc-upgrade-db-v2.php
+++ b/upgrade/class-wpsc-upgrade-db-v2.php
@@ -4546 +4546 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpsc-string-translation', $string_translations );
```

### 🔵 FILE_UPLOAD — `includes/models/class-wpsc-attachment.php:612` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-attachment.php
+++ b/includes/models/class-wpsc-attachment.php
@@ -612 +612 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$uploaded_file = wp_handle_upload( $file, $upload_overrides );
```

### 🔵 FILE_UPLOAD — `includes/models/class-wpsc-attachment.php:1322` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/models/class-wpsc-attachment.php
+++ b/includes/models/class-wpsc-attachment.php
@@ -1322 +1322 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$uploaded_file = wp_handle_upload( $file, $upload_overrides );
```

## Cross-verified false positives

### ⚫ XSS — `includes/custom-field-types/class-wpsc-cf-number.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-field-types/class-wpsc-cf-number.php
+++ b/includes/custom-field-types/class-wpsc-cf-number.php
@@ -256 +256 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					<textarea class="operand_val_1" placeholder="<?php esc_attr_e( 'One condition per line!', 'supportcandy' ); ?>" style="width: 100%;"><?php echo esc_attr( $value ); ?></textarea>
```

### ⚫ XSS — `includes/custom-field-types/class-wpsc-cf-number.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-field-types/class-wpsc-cf-number.php
+++ b/includes/custom-field-types/class-wpsc-cf-number.php
@@ -270 +270 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo intval( $value ); ?>"
```

### ⚫ XSS — `includes/custom-field-types/class-wpsc-cf-number.php:943` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-field-types/class-wpsc-cf-number.php
+++ b/includes/custom-field-types/class-wpsc-cf-number.php
@@ -943 +943 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( $value ); ?>"
```

---

```
======================================
Round Summary

Target:          supportcandy
Version:         3.5.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      90  FalsePositives(x-verified): 3
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
