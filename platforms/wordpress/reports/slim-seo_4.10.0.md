# Vulnerability Scan Report — `slim-seo` v4.10.0

- Generated: 2026-09-01 06:20:19Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `508df80e7da7de65431004385779e4c6bdb180f9d29b5dfb9384ab6797694d21`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 8 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 11 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

> Knowledge base has 19 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `src/Redirection/Api/Redirects.php:92` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Api/Redirects.php
+++ b/src/Redirection/Api/Redirects.php
@@ -92 +92 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$this->db_redirects->delete( $ids );
```

### 🟢 XSS — `src/Code.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Code.php
+++ b/src/Code.php
@@ -44 +44 @@
+// FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
 echo $code;
```

### 🟢 OPTIONS_WRITE — `src/NoCategoryBase.php:28` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/NoCategoryBase.php
+++ b/src/NoCategoryBase.php
@@ -28 +28 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### 🟢 OPTIONS_WRITE — `src/NoCategoryBase.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/NoCategoryBase.php
+++ b/src/NoCategoryBase.php
@@ -42 +42 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### 🟢 OPTIONS_WRITE — `src/Notification.php:27` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Notification.php
+++ b/src/Notification.php
@@ -27 +27 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### 🟢 OPEN_REDIRECT — `src/Redirection/Redirection.php:109` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -109 +109 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $to, home_url() ) )
 wp_redirect( $to, $status, 'Slim SEO' );
```

### 🟢 OPEN_REDIRECT — `src/Redirection/Redirection.php:141` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -141 +141 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 header( 'Location: ' . $redirect_url, true, 301 );
```

### 🟢 HEADER_INJECTION — `src/Redirection/Redirection.php:141` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -141 +141 @@
+// FIX: strip CR/LF and sanitize before header( $redirect_url )
 header( 'Location: ' . $redirect_url, true, 301 );
```

### 🟢 OPTIONS_WRITE — `src/RobotsTxt/Settings.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/RobotsTxt/Settings.php
+++ b/src/RobotsTxt/Settings.php
@@ -60 +60 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( 'slim_seo', $option );
```

### 🟢 OPTIONS_WRITE — `src/Settings/Settings.php:104` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Settings/Settings.php
+++ b/src/Settings/Settings.php
@@ -104 +104 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### 🟢 OPTIONS_WRITE — `src/Upgrade.php:33` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Upgrade.php
+++ b/src/Upgrade.php
@@ -33 +33 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### 🟢 OPTIONS_WRITE — `src/Upgrade.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Upgrade.php
+++ b/src/Upgrade.php
@@ -49 +49 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'slim_seo', $option );
```

### 🔵 CONTENT_DELETE — `src/Redirection/Post.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Post.php
+++ b/src/Redirection/Post.php
@@ -100 +100 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				$this->db_redirects->delete( [ $redirect['id'] ] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Notification.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slim_seo_dismiss_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `src/Redirection/Database/Log404.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql_query reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `src/Migration/Sources/RankMath.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $results reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `src/Migration/Sources/Redirection.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $results reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `src/Migration/Sources/Redirects301.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $results reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `src/MetaTags/Settings/Post.php:47` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in get_types - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `src/MetaTags/Settings/Term.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in get_types - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `src/Sitemaps/Manager.php:118` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in get_post_types - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/Migration/Migration.php:128` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migrate_redirects is [NO-GUARD | HIGH] with guard=wp_ajax_ss_migrate_redirects and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          slim-seo
Version:         4.10.0
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 0
Root Cause:      $this->db_redirects->delete( $ids );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
