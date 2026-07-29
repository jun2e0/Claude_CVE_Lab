# Vulnerability Scan Report — `pdf-generator-for-wp` v1.6.3

- Generated: 2026-07-29 04:34:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7429c1488b03152b81f79ad7648dd76c9170a60dd7f8ea99f8cd129325d0bb31`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `pdf-generator-for-wp.php:1143` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pdf-generator-for-wp.php
+++ b/pdf-generator-for-wp.php
@@ -1143 +1143 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload( $uploadedfile, array( 'test_form' => false ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `pdf-generator-for-wp.php:1119` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:upload_pdf_page_image`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler upload_pdf_page_image() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fb_fetch_pdf'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pdf-generator-for-wp.php:1118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upload_pdf_page_image`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax upload_pdf_page_image() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-pdf-generator-for-wp-onboarding-steps.php:126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wps_pgfw_send_onboarding_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wps_pgfw_send_onboarding_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wps_pgfw_onboarding_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-pdf-generator-for-wp-onboarding-steps.php:130` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:pgfw_skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wps_pgfw_skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-pdf-generator-for-wp-onboarding-steps.php:125` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wps_pgfw_send_onboarding_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wps_pgfw_send_onboarding_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-pdf-generator-for-wp-onboarding-steps.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pgfw_skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wps_pgfw_skip_onboarding_popup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-pdf-generator-for-wp-admin.php:2623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-pdf-generator-for-wp-admin.php
+++ b/admin/class-pdf-generator-for-wp-admin.php
@@ -2623 +2623 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_json_encode( $data );
```

---

```
======================================
Round Summary

Target:          pdf-generator-for-wp
Version:         1.6.3
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $movefile = wp_handle_upload( $uploadedfile, array( 'test_form' => false ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
