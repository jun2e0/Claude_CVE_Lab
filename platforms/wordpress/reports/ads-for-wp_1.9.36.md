# Vulnerability Scan Report — `ads-for-wp` v1.9.36

- Generated: 2026-07-28 04:26:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `54bce59633b3c0b3a0650e178540ecb7f4cb6b3b9a222fcc890bcff5206805a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/class-adsforwp-admin-settings.php:1144` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-adsforwp-admin-settings.php
+++ b/admin/class-adsforwp-admin-settings.php
@@ -1144 +1144 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_post(
```

### 🟢 SSRF — `admin/class-adsforwp-admin-common-functions.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/class-adsforwp-admin-common-functions.php
+++ b/admin/class-adsforwp-admin-common-functions.php
@@ -114 +114 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-adsforwp-ajax-selectbox.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adsforwp_create_ajax_select_box`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax adsforwp_ajax_select_creator() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/control-center.php:390` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adsforwp_review_notice_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax adsforwp_review_notice_close() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `output/class-adsforwp-output-functions.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:adsforwp_check_amp_sticky_ad_status`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler adsforwp_check_amp_sticky_ad_status() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['adsforwp_ajax_check_front_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `admin/class-adsforwp-admin-settings.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-adsforwp-admin-settings.php
+++ b/admin/class-adsforwp-admin-settings.php
@@ -278 +278 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$urls = wp_handle_upload( $_FILES['adsforwp_import_backup'], array( 'test_form' => false ) );
```

---

```
======================================
Round Summary

Target:          ads-for-wp
Version:         1.9.36
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $response   = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
