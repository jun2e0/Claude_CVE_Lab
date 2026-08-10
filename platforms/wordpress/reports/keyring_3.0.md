# Vulnerability Scan Report — `keyring` v3.0

- Generated: 2026-08-09 22:31:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8def92a13562d35c90e3016ff42ee870513a2e33c6d6a5cd0d57688922444363`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/services/extended/0-google-base.php:73` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/services/extended/0-google-base.php
+++ b/includes/services/extended/0-google-base.php
@@ -73 +73 @@
+		// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<li>' . sprintf( __( 'For the <strong>Authorized JavaScript Origins</strong>, enter the URL of your domain, e.g. <code>%s</code>.', 'keyring' ), ( is_ssl() ? 'https' : 'http' ) . '://' . $_SERVER['HTTP_HOST'] ) . '</li>';
```

### 🟠 XSS — `includes/services/extended/facebook.php:56` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/services/extended/facebook.php
+++ b/includes/services/extended/facebook.php
@@ -56 +56 @@
+		// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<li>' . sprintf( __( 'Click <strong>Settings</strong> on the left and then <strong>Advanced</strong> at the top of that page. Under <strong>Valid OAuth redirect URIs</strong>, enter your domain name. That value is probably <code>%s</code>', 'keyring' ), $_SERVER['HTTP_HOST'] ) . '</li>';
```

### 🟠 XSS — `includes/services/extended/yahoo.php:37` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/services/extended/yahoo.php
+++ b/includes/services/extended/yahoo.php
@@ -37 +37 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p>' . sprintf( __( 'To connect to Yahoo!, you need to <a href="%1$s">Create a new project</a>. Make sure you set the <strong>Access Scope</strong> to <strong>This app requires access to private user data</strong>. When you select that, you will be asked for an <strong>Application Domain</strong>, which should probably be set to <code>http://%2$s</code>. Which APIs you request access for will depend on how Keyring will be used on this site. Common ones will be <strong>Contacts</strong>, <strong>Social Directory</strong>, <strong>Status</strong>, and <strong>Updates</strong>.', 'keyring' ), 'https://developer.apps.yahoo.com/dashboard/createKey.html', $_SERVER['HTTP_HOST'] ) . '</p>';
```

### 🟡 SSRF — `includes/services/core/oauth1.php:121` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/services/core/oauth1.php
+++ b/includes/services/core/oauth1.php
@@ -121 +121 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_get( $request_token_url );
```

### 🟡 SSRF — `includes/services/core/oauth1.php:127` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/services/core/oauth1.php
+++ b/includes/services/core/oauth1.php
@@ -127 +127 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_post(
```

### 🟡 SSRF — `includes/services/core/oauth2.php:141` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/services/core/oauth2.php
+++ b/includes/services/core/oauth2.php
@@ -141 +141 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_get( $url . http_build_query( $params ) );
```

### 🟢 XSS — `keyring.php:253` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $level/$str)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/keyring.php
+++ b/keyring.php
@@ -253 +253 @@
+// FIX: esc_html( $str )   /* or esc_attr / wp_kses_post depending on context */
 $str = print_r( $str, true );
```

### 🟢 XSS — `keyring.php:258` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $level/$str)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/keyring.php
+++ b/keyring.php
@@ -258 +258 @@
+// FIX: esc_html( $str )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div style='border:solid 1px #000; padding: 5px; background: #eee;'>Keyring Warning: $str</div>";
```

### ⚪ LFI — `includes/oauth-php/OAuth.php:289` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/oauth-php/OAuth.php
+++ b/includes/oauth-php/OAuth.php
@@ -289 +289 @@
+          // FIX: use an allowlist; validate_file($POST_INPUT) and restrict to a known base dir
           file_get_contents(self::$POST_INPUT)
```

---

```
======================================
Round Summary

Target:          keyring
Version:         3.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      echo '<li>' . sprintf( __( 'For the <strong>Authorized JavaScript Origins</stron
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
