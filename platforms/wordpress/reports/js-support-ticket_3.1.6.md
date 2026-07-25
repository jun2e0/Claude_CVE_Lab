# Vulnerability Scan Report — `js-support-ticket` v3.1.6

- Generated: 2026-07-25 14:00:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c960820d78962fec170833067a72b484482b6bedbc979ee30c62eff8c962276`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `includes/classes/user.php:172` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -172 +172 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_result )   /* never interpolate raw */
             $jsst_result = jssupportticket::$_db->get_results($jsst_query);
```

### 🟠 SQLI — `includes/classes/user.php:181` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -181 +181 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_result )   /* never interpolate raw */
                 $jsst_result = jssupportticket::$_db->get_results($jsst_query);
```

### ⚪ SQLI — `includes/classes/user.php:204` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -204 +204 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_uid )   /* never interpolate raw */
         $jsst_uid = jssupportticket::$_db->get_results($jsst_query);
```

### ⚪ SQLI — `includes/classes/user.php:217` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -217 +217 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_tickets )   /* never interpolate raw */
         $jsst_tickets = jssupportticket::$_db->get_results($jsst_query);
```

### ⚪ SQLI — `includes/classes/user.php:230` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -230 +230 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $_db )   /* never interpolate raw */
         jssupportticket::$_db->query($jsst_query);
```

### ⚪ SQLI — `includes/classes/user.php:235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -235 +235 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $_db )   /* never interpolate raw */
         if (jssupportticket::$_db->query($jsst_query)) {
```

### ⚪ SQLI — `includes/classes/user.php:267` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -267 +267 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_result )   /* never interpolate raw */
         $jsst_result = jssupportticket::$_db->get_var($jsst_query);
```

### ⚪ SQLI — `includes/classes/user.php:276` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -276 +276 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_result )   /* never interpolate raw */
         $jsst_result = jssupportticket::$_db->get_row($jsst_query);
```

### ⚪ SQLI — `modules/ticket/model.php:954` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/ticket/model.php
+++ b/modules/ticket/model.php
@@ -954 +954 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_token )   /* never interpolate raw */
         $jsst_token = jssupportticket::$_db->get_var($jsst_query);
```

## Cross-verified false positives

### ⚫ SSRF — `includes/recaptchalib.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $jsst_grresponse)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/recaptchalib.php
+++ b/includes/recaptchalib.php
@@ -17 +17 @@
+// FIX: wp_http_validate_url( $jsst_response ) + host allowlist before the request
 $jsst_response = wp_remote_post( $jsst_google_url, array('body' => $jsst_post_data,'timeout'=>7,'sslverify'=>true));
```

### ⚫ XSS — `js-support-ticket.php:1235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $jsst_args)]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/js-support-ticket.php
+++ b/js-support-ticket.php
@@ -1235 +1235 @@
+// FIX: esc_html( $jsst_layout )   /* or esc_attr / wp_kses_post depending on context */
 $jsst_layout = 'print-ticket';
```

### ⚫ SQLI — `includes/classes/user.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -19 +19 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_currentuser )   /* never interpolate raw */
             $jsst_currentuser = jssupportticket::$_db->get_row($jsst_query);
```

### ⚫ SQLI — `includes/classes/user.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -70 +70 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_currentuser )   /* never interpolate raw */
                     $jsst_currentuser = jssupportticket::$_db->get_results($jsst_query);
```

### ⚫ SQLI — `includes/classes/user.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/user.php
+++ b/includes/classes/user.php
@@ -80 +80 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
                     $this->jsst_currentuser = jssupportticket::$_db->get_row($jsst_query);
```

### ⚫ SQLI — `modules/ticket/model.php:2660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ticket/model.php
+++ b/modules/ticket/model.php
@@ -2660 +2660 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_ticketid )   /* never interpolate raw */
         $jsst_ticketid = jssupportticket::$_db->get_var(jssupportticket::$_db->prepare($jsst_query, $jsst_token));
```

### ⚫ SQLI — `modules/ticket/model.php:2673` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ticket/model.php
+++ b/modules/ticket/model.php
@@ -2673 +2673 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_token )   /* never interpolate raw */
         $jsst_token = jssupportticket::$_db->get_var(jssupportticket::$_db->prepare($jsst_query, $jsst_emailaddress, $jsst_trackingid));
```

### ⚫ SQLI — `modules/ticket/model.php:2977` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ticket/model.php
+++ b/modules/ticket/model.php
@@ -2977 +2977 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $jsst_row )   /* never interpolate raw */
             $jsst_row = jssupportticket::$_db->get_var(jssupportticket::$_db->prepare($jsst_query, $jsst_token));
```

---

```
======================================
Round Summary

Target:          js-support-ticket
Version:         3.1.6
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 8
Root Cause:      $jsst_result = jssupportticket::$_db->get_results($jsst_query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
