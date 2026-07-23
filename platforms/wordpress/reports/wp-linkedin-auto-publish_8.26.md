# Vulnerability Scan Report — `wp-linkedin-auto-publish` v8.26

- Generated: 2026-07-23 12:16:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `541ab305341c27967700b40f5466096e3b8a445c9d254debe871b0fa65484e64`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 7 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `wp-linkedin-auto-publish.php:244` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-linkedin-auto-publish.php
+++ b/wp-linkedin-auto-publish.php
@@ -244 +244 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_remote_retrieve_response_code( $response ).' '.wp_remote_retrieve_response_message( $response ).' '.wp_remote_retrieve_body( $response );
```

### 🟢 XSS — `wp-linkedin-auto-publish.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-linkedin-auto-publish.php
+++ b/wp-linkedin-auto-publish.php
@@ -358 +358 @@
+// FIX: esc_html( $optionsAuth['access_token_expiry'] )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Currently authenticated: <strong>'.$optionsAuth['access_token_expiry'].'</strong></br>';
```

### 🟢 XSS — `wp-linkedin-auto-publish.php:472` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-linkedin-auto-publish.php
+++ b/wp-linkedin-auto-publish.php
@@ -472 +472 @@
+// FIX: esc_html( $authenticationMessage )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $authenticationMessage; ?></p>
```

### 🟢 XSS — `wp-linkedin-auto-publish.php:586` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-linkedin-auto-publish.php
+++ b/wp-linkedin-auto-publish.php
@@ -586 +586 @@
+// FIX: esc_html( $selectedItems )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_linkedin_autopublish_get_companies_render_profile_list_items($selectedItems);
```

### 🟢 XSS — `wp-linkedin-auto-publish.php:1196` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/wp-linkedin-auto-publish.php
+++ b/wp-linkedin-auto-publish.php
@@ -1196 +1196 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<div class="%1$s"><p>%2$s</p></div>', $class, $message );
```

### 🟢 XSS — `wp-linkedin-auto-publish.php:1203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/wp-linkedin-auto-publish.php
+++ b/wp-linkedin-auto-publish.php
@@ -1203 +1203 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<div class="%1$s"><p>%2$s</p></div>', $class, $message );
```

### 🟢 XSS — `wp-linkedin-auto-publish.php:1210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/wp-linkedin-auto-publish.php
+++ b/wp-linkedin-auto-publish.php
@@ -1210 +1210 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<div class="%1$s"><p>%2$s</p></div>', $class, $message );
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-linkedin-auto-publish.php:1797` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_dont_share`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_linkedin_autopublish_update_dont_share_option() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `wp-linkedin-auto-publish.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-linkedin-auto-publish.php
+++ b/wp-linkedin-auto-publish.php
@@ -225 +225 @@
+    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
     $response = wp_remote_post( 'https://www.linkedin.com/oauth/v2/accessToken?grant_type=authorization_code&code='.$code.'&redirect_uri='.$redirectUrl.'&client_id=8640n1zn844brm&client_secret=IDRdaazTtBBuREGS', array(
```

---

```
======================================
Round Summary

Target:          wp-linkedin-auto-publish
Version:         8.26
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      echo wp_remote_retrieve_response_code( $response ).' '.wp_remote_retrieve_respon
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
