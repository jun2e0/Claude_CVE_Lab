# Vulnerability Scan Report — `advanced-ads` v2.0.25

- Generated: 2026-07-24 13:30:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fb599c14f30786e4d9624e3e46f811d44dea1044fde17cc7c2d7d9144a3b7347`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/importers/class-xml-importer.php:286` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/importers/class-xml-importer.php
+++ b/includes/importers/class-xml-importer.php
@@ -286 +286 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( ! is_uploaded_file( $file['tmp_name'] ) || ! @ move_uploaded_file( $file['tmp_name'], $this->import_id ) || ! is_readable( $this->import_id  ) ) {
```

### 🟢 SSRF — `modules/gadsense/includes/class-mapi.php:524` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $account)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/gadsense/includes/class-mapi.php
+++ b/modules/gadsense/includes/class-mapi.php
@@ -524 +524 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $next_url, [ 'headers' => $headers ] );
```

### 🟢 SSRF — `modules/gadsense/includes/class-mapi.php:1146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/gadsense/includes/class-mapi.php
+++ b/modules/gadsense/includes/class-mapi.php
@@ -1146 +1146 @@
+// FIX: wp_http_validate_url( $child_accounts ) + host allowlist before the request
 $child_accounts = wp_remote_get( str_replace( '%pubid%', $pub_id, $list_child_url ), [ 'headers' => $headers ] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/pef/class-module.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:advanced_ads_pef`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/rest/class-utilities.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-utilities.php
+++ b/includes/rest/class-utilities.php
@@ -109 +109 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( 'https://wpadvancedads.com/wp-json/wp/v2' . $endpoint );
```

### ⚫ SSRF — `modules/gadsense/includes/class-mapi.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $account)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/gadsense/includes/class-mapi.php
+++ b/modules/gadsense/includes/class-mapi.php
@@ -428 +428 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, [ 'headers' => [ 'Authorization' => 'Bearer ' . $access_token ] ] );
```

### ⚫ SSRF — `modules/gadsense/includes/class-mapi.php:1119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/gadsense/includes/class-mapi.php
+++ b/modules/gadsense/includes/class-mapi.php
@@ -1119 +1119 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, [ 'headers' => $headers ] );
```

### ⚫ XSS — `modules/gadsense/admin/views/connect-adsense.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/gadsense/admin/views/connect-adsense.php
+++ b/modules/gadsense/admin/views/connect-adsense.php
@@ -43 +43 @@
+		// FIX: esc_html( $_get['code'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" id="advads-adsense-oauth-code" value="<?php echo esc_attr( urldecode( $_get['code'] ) ); ?>" />
```

---

```
======================================
Round Summary

Target:          advanced-ads
Version:         2.0.25
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      if ( ! is_uploaded_file( $file['tmp_name'] ) || ! @ move_uploaded_file( $file['t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
