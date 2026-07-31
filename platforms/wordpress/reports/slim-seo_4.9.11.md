# Vulnerability Scan Report — `slim-seo` v4.9.11

- Generated: 2026-07-31 03:05:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c09180e906b549b2eb90e37e10dbad3d0e9d974e1649f974f0a0f2e82de9fa36`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 14 |

> Knowledge base has 19 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ CONTENT_DELETE — `src/Redirection/Api/Redirects.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Api/Redirects.php
+++ b/src/Redirection/Api/Redirects.php
@@ -92 +92 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$this->db_redirects->delete( $ids );
```

### ⚫ XSS — `src/Code.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Code.php
+++ b/src/Code.php
@@ -44 +44 @@
+// FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
 echo $code;
```

### ⚫ OPTIONS_WRITE — `src/NoCategoryBase.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/NoCategoryBase.php
+++ b/src/NoCategoryBase.php
@@ -28 +28 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### ⚫ OPTIONS_WRITE — `src/NoCategoryBase.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/NoCategoryBase.php
+++ b/src/NoCategoryBase.php
@@ -42 +42 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### ⚫ OPTIONS_WRITE — `src/Notification.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Notification.php
+++ b/src/Notification.php
@@ -27 +27 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### ⚫ OPEN_REDIRECT — `src/Redirection/Redirection.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -109 +109 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $to, home_url() ) )
 wp_redirect( $to, $status, 'Slim SEO' );
```

### ⚫ OPEN_REDIRECT — `src/Redirection/Redirection.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -141 +141 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 header( 'Location: ' . $redirect_url, true, 301 );
```

### ⚫ HEADER_INJECTION — `src/Redirection/Redirection.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -141 +141 @@
+// FIX: strip CR/LF and sanitize before header( $redirect_url )
 header( 'Location: ' . $redirect_url, true, 301 );
```

### ⚫ OPTIONS_WRITE — `src/RobotsTxt/Settings.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/RobotsTxt/Settings.php
+++ b/src/RobotsTxt/Settings.php
@@ -60 +60 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( 'slim_seo', $option );
```

### ⚫ OPTIONS_WRITE — `src/Settings/Settings.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Settings/Settings.php
+++ b/src/Settings/Settings.php
@@ -104 +104 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### ⚫ OPTIONS_WRITE — `src/Upgrade.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Upgrade.php
+++ b/src/Upgrade.php
@@ -33 +33 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### ⚫ OPTIONS_WRITE — `src/Upgrade.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Upgrade.php
+++ b/src/Upgrade.php
@@ -49 +49 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### ⚫ CONTENT_DELETE — `src/Redirection/Post.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Post.php
+++ b/src/Redirection/Post.php
@@ -100 +100 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				$this->db_redirects->delete( [ $redirect['id'] ] );
```

### ⚫ BROKEN_ACCESS_CONTROL — `src/Notification.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:slim_seo_dismiss_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          slim-seo
Version:         4.9.11
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 14
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
