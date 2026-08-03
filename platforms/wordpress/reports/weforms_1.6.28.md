# Vulnerability Scan Report — `weforms` v1.6.28

- Generated: 2026-08-03 07:38:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60b25ffc4254c69b28eb79520c0e07b0ba7a3e8424922301a144c54c5c964999`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 22 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/admin/class-admin-tools.php:18` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-tools.php
+++ b/includes/admin/class-admin-tools.php
@@ -18 +18 @@
+// FIX: use an allowlist; validate_file($encode_data) and restrict to a known base dir
 $encode_data = file_get_contents( $file );
```

### 🟢 OPEN_REDIRECT — `includes/api/class-weforms-form-fields-controller.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-fields-controller.php
+++ b/includes/api/class-weforms-form-fields-controller.php
@@ -127 +127 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `includes/api/class-weforms-form-fields-controller.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-fields-controller.php
+++ b/includes/api/class-weforms-form-fields-controller.php
@@ -127 +127 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `includes/api/class-weforms-form-fields-controller.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-fields-controller.php
+++ b/includes/api/class-weforms-form-fields-controller.php
@@ -139 +139 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) count( $data )  );
```

### 🟢 HEADER_INJECTION — `includes/api/class-weforms-form-integration-controller.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-integration-controller.php
+++ b/includes/api/class-weforms-form-integration-controller.php
@@ -70 +70 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) count( $data['integrations'] )  );
```

### 🟢 OPEN_REDIRECT — `includes/api/class-weforms-form-integration-controller.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-integration-controller.php
+++ b/includes/api/class-weforms-form-integration-controller.php
@@ -120 +120 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `includes/api/class-weforms-form-integration-controller.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-integration-controller.php
+++ b/includes/api/class-weforms-form-integration-controller.php
@@ -120 +120 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `includes/api/class-weforms-form-notification-controller.php:104` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-notification-controller.php
+++ b/includes/api/class-weforms-form-notification-controller.php
@@ -104 +104 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) count( $data ) );
```

### 🟢 OPEN_REDIRECT — `includes/api/class-weforms-form-notification-controller.php:183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-notification-controller.php
+++ b/includes/api/class-weforms-form-notification-controller.php
@@ -183 +183 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `includes/api/class-weforms-form-notification-controller.php:183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-notification-controller.php
+++ b/includes/api/class-weforms-form-notification-controller.php
@@ -183 +183 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `includes/api/class-weforms-form-settings-controller.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api/class-weforms-form-settings-controller.php
+++ b/includes/api/class-weforms-form-settings-controller.php
@@ -71 +71 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) count( $data ) );
```

### 🟢 LFI — `trunk/includes/admin/class-admin-tools.php:18` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/trunk/includes/admin/class-admin-tools.php
+++ b/trunk/includes/admin/class-admin-tools.php
@@ -18 +18 @@
+// FIX: use an allowlist; validate_file($encode_data) and restrict to a known base dir
 $encode_data = file_get_contents( $file );
```

### 🟢 OPEN_REDIRECT — `trunk/includes/api/class-weforms-form-fields-controller.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-fields-controller.php
+++ b/trunk/includes/api/class-weforms-form-fields-controller.php
@@ -127 +127 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `trunk/includes/api/class-weforms-form-fields-controller.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-fields-controller.php
+++ b/trunk/includes/api/class-weforms-form-fields-controller.php
@@ -127 +127 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `trunk/includes/api/class-weforms-form-fields-controller.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-fields-controller.php
+++ b/trunk/includes/api/class-weforms-form-fields-controller.php
@@ -139 +139 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) count( $data )  );
```

### 🟢 HEADER_INJECTION — `trunk/includes/api/class-weforms-form-integration-controller.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-integration-controller.php
+++ b/trunk/includes/api/class-weforms-form-integration-controller.php
@@ -70 +70 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) count( $data['integrations'] )  );
```

### 🟢 OPEN_REDIRECT — `trunk/includes/api/class-weforms-form-integration-controller.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-integration-controller.php
+++ b/trunk/includes/api/class-weforms-form-integration-controller.php
@@ -120 +120 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `trunk/includes/api/class-weforms-form-integration-controller.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-integration-controller.php
+++ b/trunk/includes/api/class-weforms-form-integration-controller.php
@@ -120 +120 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `trunk/includes/api/class-weforms-form-notification-controller.php:104` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-notification-controller.php
+++ b/trunk/includes/api/class-weforms-form-notification-controller.php
@@ -104 +104 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) count( $data ) );
```

### 🟢 OPEN_REDIRECT — `trunk/includes/api/class-weforms-form-notification-controller.php:183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-notification-controller.php
+++ b/trunk/includes/api/class-weforms-form-notification-controller.php
@@ -183 +183 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `trunk/includes/api/class-weforms-form-notification-controller.php:183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-notification-controller.php
+++ b/trunk/includes/api/class-weforms-form-notification-controller.php
@@ -183 +183 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, $this->rest_base, $form->id ) ) );
```

### 🟢 HEADER_INJECTION — `trunk/includes/api/class-weforms-form-settings-controller.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/trunk/includes/api/class-weforms-form-settings-controller.php
+++ b/trunk/includes/api/class-weforms-form-settings-controller.php
@@ -71 +71 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) count( $data ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-ajax-upload.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpuf_upload_file`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler upload_file() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpuf-upload-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-ajax.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:weforms_frontend_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_frontend_submission() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpuf_form_add'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-promotion.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:weforms-dismiss-promotional-offer-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_promotional_offer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-promotion.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:weforms-dismiss-review-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/includes/class-ajax-upload.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpuf_upload_file`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler upload_file() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpuf-upload-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/includes/class-ajax.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:weforms_frontend_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_frontend_submission() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpuf_form_add'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/includes/admin/class-promotion.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:weforms-dismiss-promotional-offer-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_promotional_offer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/includes/admin/class-promotion.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:weforms-dismiss-review-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-ajax.php:861` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ajax.php
+++ b/includes/class-ajax.php
@@ -861 +861 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $google_captcha_url,
```

### ⚫ SSRF — `trunk/includes/class-ajax.php:861` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/includes/class-ajax.php
+++ b/trunk/includes/class-ajax.php
@@ -861 +861 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $google_captcha_url,
```

### ⚫ XSS — `includes/class-frontend-form.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-frontend-form.php
+++ b/includes/class-frontend-form.php
@@ -110 +110 @@
+                // FIX: esc_html( $_GET['success_message'] )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo wp_kses_post( $_GET['success_message'] ); ?>
```

### ⚫ XSS — `trunk/includes/class-frontend-form.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/trunk/includes/class-frontend-form.php
+++ b/trunk/includes/class-frontend-form.php
@@ -110 +110 @@
+                // FIX: esc_html( $_GET['success_message'] )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo wp_kses_post( $_GET['success_message'] ); ?>
```

---

```
======================================
Round Summary

Target:          weforms
Version:         1.6.28
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      30  FalsePositives(x-verified): 4
Root Cause:      $encode_data = file_get_contents( $file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
