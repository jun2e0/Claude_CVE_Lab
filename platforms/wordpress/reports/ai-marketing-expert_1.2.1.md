# Vulnerability Scan Report — `ai-marketing-expert` v1.2.1

- Generated: 2026-08-18 00:47:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `886dd0900cb9385616d698d2c32762bbb6cb3323ad1e65a8eb18bf13739184d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 RCE — `modules/email-marketing/controllers/class-settings-controller.php:304` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-settings-controller.php
+++ b/modules/email-marketing/controllers/class-settings-controller.php
@@ -304 +304 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 				$value = call_user_func( $sanitizer, $request->get_param( $key ) );
```

### 🟠 RCE — `modules/email-marketing/controllers/class-subscriber-controller.php:1030` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-subscriber-controller.php
+++ b/modules/email-marketing/controllers/class-subscriber-controller.php
@@ -1030 +1030 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $key ] ) + allowlist
 				$data[ $key ] = call_user_func( $sanitizer, $r->get_param( $key ) );
```

### 🟠 CONTENT_DELETE — `modules/email-marketing/controllers/class-template-controller.php:115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-template-controller.php
+++ b/modules/email-marketing/controllers/class-template-controller.php
@@ -115 +115 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$wpdb->delete( "{$wpdb->prefix}aime_templates", array( 'id' => absint( $request->get_param( 'id' ) ) ) );
```

### 🟢 OPTIONS_WRITE — `includes/class-ai-provider.php:350` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-ai-provider.php
+++ b/includes/class-ai-provider.php
@@ -350 +350 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION_KEY, $connections, false );
```

### 🟢 OPTIONS_WRITE — `includes/class-ai-provider.php:398` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-ai-provider.php
+++ b/includes/class-ai-provider.php
@@ -398 +398 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION_KEY, $connections, false );
```

### 🟢 SSRF — `includes/class-ai-provider.php:2851` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $api_key/$base_url/$model)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-ai-provider.php
+++ b/includes/class-ai-provider.php
@@ -2851 +2851 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $base_url . '/chat/completions', array(
```

### 🟢 SSRF — `includes/class-ai-provider.php:2885` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $api_key/$base_url/$model)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-ai-provider.php
+++ b/includes/class-ai-provider.php
@@ -2885 +2885 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $base_url . '/messages', array(
```

### 🟢 OPTIONS_WRITE — `includes/class-smtp-provider.php:386` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $connections)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-smtp-provider.php
+++ b/includes/class-smtp-provider.php
@@ -386 +386 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION_KEY, $connections, false );
```

### ⚪ OPTIONS_WRITE — `modules/email-marketing/controllers/class-settings-controller.php:310` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-settings-controller.php
+++ b/modules/email-marketing/controllers/class-settings-controller.php
@@ -310 +310 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'aime_' . $key, $value, false );
```

### ⚪ SQLI — `modules/email-marketing/controllers/class-subscriber-controller.php:1209` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-subscriber-controller.php
+++ b/modules/email-marketing/controllers/class-subscriber-controller.php
@@ -1209 +1209 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 		$rows = $wpdb->get_results(
```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-encryption.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-rest-api.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/chatbot/controllers/class-public-controller.php:608` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `modules/email-marketing/controllers/class-subscriber-controller.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-subscriber-controller.php
+++ b/modules/email-marketing/controllers/class-subscriber-controller.php
@@ -78 +78 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $wpdb->get_results( empty( $params ) ? $data_sql : $wpdb->prepare( $data_sql, ...$params ) ); // phpcs:ignore
```

### ⚫ SQLI — `modules/email-marketing/controllers/class-campaign-controller.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-campaign-controller.php
+++ b/modules/email-marketing/controllers/class-campaign-controller.php
@@ -72 +72 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}aime_campaigns WHERE id = %d", absint( $request->get_param( 'id' ) ) ) );
```

### ⚫ SQLI — `modules/email-marketing/controllers/class-funnel-controller.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-funnel-controller.php
+++ b/modules/email-marketing/controllers/class-funnel-controller.php
@@ -197 +197 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $sequences )   /* never interpolate raw */
 		$sequences = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$p}aime_funnel_sequences WHERE funnel_id = %d ORDER BY sequence ASC", $id ), ARRAY_A );
```

### ⚫ SQLI — `modules/email-marketing/controllers/class-template-controller.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/email-marketing/controllers/class-template-controller.php
+++ b/modules/email-marketing/controllers/class-template-controller.php
@@ -75 +75 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}aime_templates WHERE id = %d", absint( $request->get_param( 'id' ) ) ) );
```

### ⚫ SQLI — `modules/social-media/controllers/class-post-controller.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/social-media/controllers/class-post-controller.php
+++ b/modules/social-media/controllers/class-post-controller.php
@@ -69 +69 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
 			$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i p WHERE p.status = %s AND p.account_id = %d AND p.content LIKE %s', $posts_table, $status, $account, $search_like ) );
```

### ⚫ SQLI — `modules/social-media/controllers/class-post-controller.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/social-media/controllers/class-post-controller.php
+++ b/modules/social-media/controllers/class-post-controller.php
@@ -88 +88 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
 			$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i p WHERE p.status = %s AND p.account_id = %d', $posts_table, $status, $account ) );
```

### ⚫ SQLI — `modules/social-media/controllers/class-post-controller.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/social-media/controllers/class-post-controller.php
+++ b/modules/social-media/controllers/class-post-controller.php
@@ -106 +106 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
 			$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i p WHERE p.status = %s AND p.content LIKE %s', $posts_table, $status, $search_like ) );
```

### ⚫ SQLI — `modules/social-media/controllers/class-post-controller.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/social-media/controllers/class-post-controller.php
+++ b/modules/social-media/controllers/class-post-controller.php
@@ -142 +142 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
 			$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i p WHERE p.status = %s', $posts_table, $status ) );
```

---

```
======================================
Round Summary

Target:          ai-marketing-expert
Version:         1.2.1
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 8
Root Cause:      $value = call_user_func( $sanitizer, $request->get_param( $key ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
