# Vulnerability Scan Report — `groundhogg` v4.5.13

- Generated: 2026-07-20 14:51:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08770d352e574c1a8984df56b7d6fd75af5f71effcf4b50eb948c0fccd694123`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `api/v4/emails-api.php:285` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/api/v4/emails-api.php
+++ b/api/v4/emails-api.php
@@ -285 +285 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $thumb_url );
```

### 🟠 XSS — `api/v4/emails-api.php:344` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/api/v4/emails-api.php
+++ b/api/v4/emails-api.php
@@ -344 +344 @@
+// FIX: esc_html( $image )   /* or esc_attr / wp_kses_post depending on context */
 echo $image;
```

### 🟡 SQLI — `api/v3/data-api.php:108` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/api/v3/data-api.php
+++ b/api/v3/data-api.php
@@ -108 +108 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = get_db( $db )->query( $request->get_param( 'query' ) );
```

### 🟡 SQLI — `api/v3/email-api.php:106` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/api/v3/email-api.php
+++ b/api/v3/email-api.php
@@ -106 +106 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $emails )   /* never interpolate raw */
 $emails = get_db( 'emails' )->query( $query );
```

### 🟡 SQLI — `api/v4/base-object-api.php:571` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/api/v4/base-object-api.php
+++ b/api/v4/base-object-api.php
@@ -571 +571 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $this->get_db_table()->query( $query );
```

### 🟡 SQLI — `api/v4/tasks-api.php:160` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/api/v4/tasks-api.php
+++ b/api/v4/tasks-api.php
@@ -160 +160 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $this->get_db_table()->query( $query );
```

### 🟡 SSRF — `includes/lib/edd/GH_EDD_SL_Plugin_Updater.php:519` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/edd/GH_EDD_SL_Plugin_Updater.php
+++ b/includes/lib/edd/GH_EDD_SL_Plugin_Updater.php
@@ -519 +519 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_get( $this->api_url, array(
```

### 🟡 DESERIALIZE — `includes/lib/edd/GH_EDD_SL_Plugin_Updater.php:531` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/edd/GH_EDD_SL_Plugin_Updater.php
+++ b/includes/lib/edd/GH_EDD_SL_Plugin_Updater.php
@@ -531 +531 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟢 HEADER_INJECTION — `includes/functions.php:1357` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1357 +1357 @@
+// FIX: strip CR/LF and sanitize before header( $cookie )
 return setcookie( $cookie, $value, time() + $expiration, COOKIEPATH, COOKIE_DOMAIN );
```

---

```
======================================
Round Summary

Target:          groundhogg
Version:         4.5.13
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get( $thumb_url );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
