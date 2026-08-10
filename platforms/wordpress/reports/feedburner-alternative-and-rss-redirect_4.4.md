# Vulnerability Scan Report — `feedburner-alternative-and-rss-redirect` v4.4

- Generated: 2026-08-10 00:36:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c0c0e255ebe844cfe286ba597ddfa277a180aa5208ba689a887b2781378e0958`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🔶 SQL_INJECTION — `libs/sfmRedirectActions.class.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $get_feed reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `libs/sfmRedirectActions.class.php:239` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `libs/sfmRedirectActions.class.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/sfmRedirectActions.class.php
+++ b/libs/sfmRedirectActions.class.php
@@ -228 +228 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $respons )   /* never interpolate raw */
 $respons = $wpdb->get_row(
```

### ⚫ SQLI — `libs/sfmRedirectActions.class.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/sfmRedirectActions.class.php
+++ b/libs/sfmRedirectActions.class.php
@@ -239 +239 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data = $wpdb->query("UPDATE $table SET redirect_status=1 where rid=$existence");
```

### ⚫ SQLI — `libs/sfmRedirectActions.class.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/sfmRedirectActions.class.php
+++ b/libs/sfmRedirectActions.class.php
@@ -339 +339 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query('UPDATE '.$wpdb->prefix.$this->SFM_REDIRECTION_TABLE.' SET redirect_status=0 WHERE sf_feedid="'.sanitize_text_field($_POST['feed_id']).'"');
```

### ⚫ SSRF — `libs/sfmRedirectActions.class.php:600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/sfmRedirectActions.class.php
+++ b/libs/sfmRedirectActions.class.php
@@ -600 +600 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($this->SFM_SETUP_URL.sanitize_text_field($_POST['feed_id'])."/Y");
```

---

```
======================================
Round Summary

Target:          feedburner-alternative-and-rss-redirect
Version:         4.4
Finding:         sql_injection via $wpdb->query
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 4
Root Cause:      $get_feed = $wpdb->get_row('SELECT *  from '.$wpdb->prefix.$this->SFM_REDIRECTIO
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
