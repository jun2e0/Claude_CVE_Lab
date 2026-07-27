# Vulnerability Scan Report — `rafflepress` v1.12.23

- Generated: 2026-07-26 23:51:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `33e03822b7df632208dd885fd4e99a38e300acbd99424f047c5f75d1299db054`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 15 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 21 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `app/license.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/license.php
+++ b/app/license.php
@@ -86 +86 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `app/rafflepress.php:199` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/rafflepress.php
+++ b/app/rafflepress.php
@@ -199 +199 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 FILE_UPLOAD — `app/rafflepress.php:747` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/rafflepress.php
+++ b/app/rafflepress.php
@@ -747 +747 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload_info            = wp_handle_upload(
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/review.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_review_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:477` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rafflepress_lite_action_token`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler rafflepress_lite_action_token() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:480` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rafflepress_lite_giveaway_api`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler rafflepress_lite_giveaway_api() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:485` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rafflepress_lite_run_one_click_upgrade`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler rafflepress_lite_run_one_click_upgrade() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:423` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_dismiss_settings_lite_cta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_dismiss_settings_lite_cta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:424` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:425` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_save_api_key`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_save_api_key() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:426` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_save_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_save_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:429` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_save_slug`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_save_slug() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:433` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_duplicate_giveaway`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_duplicate_giveaway() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:438` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_end_giveaway`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_end_giveaway() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:439` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_start_giveaway`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_start_giveaway() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:440` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_enable_disable_giveaway`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_enable_disable_giveaway() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:476` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_action_token`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_action_token() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:479` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rafflepress_lite_giveaway_api`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax rafflepress_lite_giveaway_api() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `app/rafflepress.php:591` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/rafflepress.php
+++ b/app/rafflepress.php
@@ -591 +591 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( RAFFLEPRESS_API_URL . 'twitter-follow-check?source=' . $source . '&target=' . $target . '&api_token=' . $api_token );
```

### ⚫ XSS — `app/rafflepress.php:947` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/rafflepress.php
+++ b/app/rafflepress.php
@@ -947 +947 @@
+// FIX: esc_html( $iframe_uid )   /* or esc_attr / wp_kses_post depending on context */
 insertIframe( '<?php echo absint( $iframe_uid ); ?>','<?php echo esc_url_raw( trailingslashit( home_url() ) . '?rafflepress_page=rafflepress_render&rafflepress_id=' . urlencode($id) . '&iframe=1&giframe=' . urlencode($a['giframe']) . '&rpr=' . urlencode($ref) . '&parent_url=' . urlencode( $parent_url ) ); ?>&<?php echo absint( wp_rand( 1, 99999 ) ); ?>&rp-email='+rafflepress_getParameterByName('rp-email',location.href)+'&rp-name='+rafflepress_getParameterByName('rp-name',location.href),'<?php echo esc_html( $a['min_height'] ); ?>' );
```

### ⚫ XSS — `app/rafflepress.php:1119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/rafflepress.php
+++ b/app/rafflepress.php
@@ -1119 +1119 @@
+// FIX: esc_html( $iframe_uid )   /* or esc_attr / wp_kses_post depending on context */
 insertIframe( '<?php echo absint( $iframe_uid ); ?>','<?php echo esc_url_raw( trailingslashit( home_url() ) . '?rafflepress_page=rafflepress_render&rafflepress_id=' . urlencode($id) . '&iframe=1&giframe=' . urlencode($a['giframe']) . '&rpr=' . urlencode($ref) . '&parent_url=' . urlencode( $parent_url ) ); ?>&<?php echo absint( wp_rand( 1, 99999 ) ); ?>','<?php echo esc_html( $a['min_height'] ); ?>' );
```

---

```
======================================
Round Summary

Target:          rafflepress
Version:         1.12.23
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      18  FalsePositives(x-verified): 3
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
