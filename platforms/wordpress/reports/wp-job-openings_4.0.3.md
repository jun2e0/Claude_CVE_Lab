# Vulnerability Scan Report — `wp-job-openings` v4.0.3

- Generated: 2026-07-25 09:52:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b7c0fba0a5a08f6c0c7d1fd8b0f1a0de960b3c10dc2e49114f4539494492cdf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/class-awsm-job-openings-meta.php:313` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-awsm-job-openings-meta.php
+++ b/admin/class-awsm-job-openings-meta.php
@@ -313 +313 @@
+// FIX: use an allowlist; validate_file($file_details['file_name']) and restrict to a known base dir
 readfile( $file_details['file_name'] );
```

### 🟡 LFI — `admin/templates/base.php:48` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/templates/base.php
+++ b/admin/templates/base.php
@@ -48 +48 @@
+// FIX: use an allowlist; validate_file($settings_filename) and restrict to a known base dir
 include_once $settings_filename;
```

### 🔵 RCE — `admin/class-awsm-job-openings-info.php:80` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-awsm-job-openings-info.php
+++ b/admin/class-awsm-job-openings-info.php
@@ -80 +80 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field_val ) + allowlist
 					$field_val = call_user_func( $option_details['sanitize_cb'], $_POST[ $option ] );
```

### 🔵 FILE_UPLOAD — `inc/class-awsm-job-openings-form.php:522` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-awsm-job-openings-form.php
+++ b/inc/class-awsm-job-openings-form.php
@@ -522 +522 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$movefile = wp_handle_upload( $attachment, $override );
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-job-openings.php:104` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:awsm_view_count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler job_views_handler() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['awsm_view_count_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-job-openings.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:awsm_view_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax job_views_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-awsm-job-openings-block.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:block_jobfilter`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler awsm_block_posts_filters() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['awsm_block_ajax'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-awsm-job-openings-block.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:block_loadmore`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler awsm_block_posts_filters() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['awsm_block_ajax'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-awsm-job-openings-filters.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:jobfilter`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler awsm_posts_filters() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-awsm-job-openings-filters.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:loadmore`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler awsm_posts_filters() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `wp-job-openings.php:1134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-job-openings.php
+++ b/wp-job-openings.php
@@ -1134 +1134 @@
+			// FIX: esc_html( $date_range_from )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="text" class="awsm-application-date-filter" id="awsm_application_date_filter_from" name="awsm_filter_by_date_from" placeholder="' . esc_attr__( 'Date From', 'wp-job-openings' ) . '" value="' . esc_attr( $date_range_from ) . '" />';
```

### ⚫ XSS — `wp-job-openings.php:1135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-job-openings.php
+++ b/wp-job-openings.php
@@ -1135 +1135 @@
+			// FIX: esc_html( $date_range_to )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="text" class="awsm-application-date-filter" id="awsm_application_date_filter_to" name="awsm_filter_by_date_to" placeholder="' . esc_attr__( 'Date To', 'wp-job-openings' ) . '" value="' . esc_attr( $date_range_to ) . '" />';
```

---

```
======================================
Round Summary

Target:          wp-job-openings
Version:         4.0.3
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 2
Root Cause:      readfile( $file_details['file_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
