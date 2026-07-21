# Vulnerability Scan Report — `automatorwp` v5.8.1

- Generated: 2026-07-20 16:39:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1816931b80b7bbff2efb4ca425d74e35fd4adbde219f4a9f74ed6d5640818cf5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `integrations/activecampaign/includes/ajax-functions.php:37` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/integrations/activecampaign/includes/ajax-functions.php
+++ b/integrations/activecampaign/includes/ajax-functions.php
@@ -37 +37 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url . '/api/3', array(
```

### 🟡 SSRF — `integrations/campaign-monitor/includes/ajax-functions.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/integrations/campaign-monitor/includes/ajax-functions.php
+++ b/integrations/campaign-monitor/includes/ajax-functions.php
@@ -40 +40 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url . 'clients.json', array(
```

### 🟡 SSRF — `integrations/clickup/includes/ajax-functions.php:37` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/integrations/clickup/includes/ajax-functions.php
+++ b/integrations/clickup/includes/ajax-functions.php
@@ -37 +37 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url . '/team', array(
```

### 🟡 SSRF — `integrations/mailerlite/includes/ajax-functions.php:32` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/integrations/mailerlite/includes/ajax-functions.php
+++ b/integrations/mailerlite/includes/ajax-functions.php
@@ -32 +32 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url . '/api/subscribers', array(
```

### 🟡 SSRF — `libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php:522` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php
+++ b/libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php
@@ -522 +522 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php:529` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php
+++ b/libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php
@@ -529 +529 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟢 OPEN_REDIRECT — `libraries/ct/includes/class-ct-edit-view.php:395` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/libraries/ct/includes/class-ct-edit-view.php
+++ b/libraries/ct/includes/class-ct-edit-view.php
@@ -395 +395 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 wp_redirect( $location );
```

### 🔵 RCE — `includes/ajax-functions.php:561` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -561 +561 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $post_type ) + allowlist
             $post_type = call_user_func( $post_type_cb );
```

### 🟣 BROKEN_ACCESS_CONTROL — `integrations/mailerlite/includes/ajax-functions.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:automatorwp_mailerlite_authorize`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax automatorwp_mailerlite_ajax_authorize() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `integrations/automatorwp/actions/redirect-user.php:146` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:automatorwp_check_for_redirect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_check_for_redirect() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/notices.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:automatorwp_hide_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax automatorwp_ajax_hide_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `integrations/aweber/includes/admin.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/integrations/aweber/includes/admin.php
+++ b/integrations/aweber/includes/admin.php
@@ -175 +175 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://auth.aweber.com/oauth2/token', $params );
```

### ⚫ SSRF — `integrations/zoom/includes/admin.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/integrations/zoom/includes/admin.php
+++ b/integrations/zoom/includes/admin.php
@@ -177 +177 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://zoom.us/oauth/token', $params );
```

### ⚫ XSS — `includes/custom-tables/automations.php:619` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-tables/automations.php
+++ b/includes/custom-tables/automations.php
@@ -619 +619 @@
+        // FIX: esc_html( $messages[$_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div id="message" class="updated notice is-dismissible"><p>' . esc_html( $messages[$_GET['message']] ) . '</p></div>';
```

### ⚫ XSS — `libraries/ct/includes/class-ct-list-table.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/ct/includes/class-ct-list-table.php
+++ b/libraries/ct/includes/class-ct-list-table.php
@@ -59 +59 @@
+                    // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `libraries/ct/includes/class-ct-list-table.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/ct/includes/class-ct-list-table.php
+++ b/libraries/ct/includes/class-ct-list-table.php
@@ -64 +64 @@
+                // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( $_REQUEST['order'] ) ) . '" />';
```

---

```
======================================
Round Summary

Target:          automatorwp
Version:         5.8.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 5
Root Cause:      $response = wp_remote_get( $url . '/api/3', array(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
