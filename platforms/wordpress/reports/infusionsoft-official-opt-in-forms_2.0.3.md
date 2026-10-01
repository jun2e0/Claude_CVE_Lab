# Vulnerability Scan Report — `infusionsoft-official-opt-in-forms` v2.0.3

- Generated: 2026-10-01 09:35:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7f7b1121e0c3d2bd5f007aba437997f3031ca6dd27d4a72dbf7257534d323320`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔶 axis_review | 6 |
| 🟣 authz_review | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `subscription/infusionsoft/xmlrpc/demo/client/comment.php:74` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/subscription/infusionsoft/xmlrpc/demo/client/comment.php
+++ b/subscription/infusionsoft/xmlrpc/demo/client/comment.php
@@ -74 +74 @@
+   // FIX: esc_html( $_GET["comment"] )   /* or esc_attr / wp_kses_post depending on context */
    value="<?php echo @$_GET["comment"];?>" />
```

### 🟠 XSS — `subscription/infusionsoft/xmlrpc/demo/client/comment.php:76` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/subscription/infusionsoft/xmlrpc/demo/client/comment.php
+++ b/subscription/infusionsoft/xmlrpc/demo/client/comment.php
@@ -76 +76 @@
+   // FIX: esc_html( $chanid )   /* or esc_attr / wp_kses_post depending on context */
    value="<?php echo $chanid; ?>" />
```

### 🟠 XSS — `subscription/infusionsoft/xmlrpc/demo/client/comment.php:78` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/subscription/infusionsoft/xmlrpc/demo/client/comment.php
+++ b/subscription/infusionsoft/xmlrpc/demo/client/comment.php
@@ -78 +78 @@
+   // FIX: esc_html( $catid )   /* or esc_attr / wp_kses_post depending on context */
    value="<?php echo $catid; ?>" />
```

### 🟠 XSS — `subscription/infusionsoft/xmlrpc/demo/client/comment.php:122` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches print with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/subscription/infusionsoft/xmlrpc/demo/client/comment.php
+++ b/subscription/infusionsoft/xmlrpc/demo/client/comment.php
@@ -122 +122 @@
+			// FIX: esc_html( $v['id'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ($v['id']==$chanid) print "\" selected=\"selected\"";
```

### 🟠 XSS — `subscription/infusionsoft/xmlrpc/demo/client/comment.php:134` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/subscription/infusionsoft/xmlrpc/demo/client/comment.php
+++ b/subscription/infusionsoft/xmlrpc/demo/client/comment.php
@@ -134 +134 @@
+// FIX: esc_html( $catid )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="oc" value="<?php echo $catid; ?>" />
```

### 🟡 SQLI — `infusionsoft.php:990` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/infusionsoft.php
+++ b/infusionsoft.php
@@ -990 +990 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( $sql );
```

### 🟡 LFI — `infusionsoft.php:2541` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/infusionsoft.php
+++ b/infusionsoft.php
@@ -2541 +2541 @@
+// FIX: use an allowlist; validate_file($service) and restrict to a known base dir
 require_once( INF_INFUSIONSOFT_PLUGIN_DIR . 'includes/classes/integrations/class.infusionsoft-' . $service . '.php' );
```

### 🟡 LFI — `infusionsoft.php:2604` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/infusionsoft.php
+++ b/infusionsoft.php
@@ -2604 +2604 @@
+// FIX: use an allowlist; validate_file($service) and restrict to a known base dir
 require_once( INF_INFUSIONSOFT_PLUGIN_DIR . 'includes/classes/integrations/class.infusionsoft-' . $service . '.php' );
```

### 🟡 XSS — `subscription/infusionsoft/xmlrpc/demo/client/comment.php:146` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/subscription/infusionsoft/xmlrpc/demo/client/comment.php
+++ b/subscription/infusionsoft/xmlrpc/demo/client/comment.php
@@ -146 +146 @@
+// FIX: esc_html( $v['title'] )   /* or esc_attr / wp_kses_post depending on context */
 print "<td><b>" . $v['title'] . "</b><br />";
```

### 🟡 XSS — `subscription/infusionsoft/xmlrpc/demo/client/comment.php:150` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/subscription/infusionsoft/xmlrpc/demo/client/comment.php
+++ b/subscription/infusionsoft/xmlrpc/demo/client/comment.php
@@ -150 +150 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 print "<a href=\"comment.php?catid=${catid}&chanid=${chanid}&" .
```

### 🔵 LFI — `dashboard/dashboard.php:1378` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/dashboard/dashboard.php
+++ b/dashboard/dashboard.php
@@ -1378 +1378 @@
+		// FIX: use an allowlist; validate_file($dashboard_settings) and restrict to a known base dir
 		$dashboard_settings = (array) json_decode( file_get_contents( $import_file ), true );
```

### ⚪ XSS — `subscription/infusionsoft/xmlrpc/demo/client/comment.php:107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/subscription/infusionsoft/xmlrpc/demo/client/comment.php
+++ b/subscription/infusionsoft/xmlrpc/demo/client/comment.php
@@ -107 +107 @@
+		// FIX: esc_html( $v['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ($v['id']==$catid) print " selected=\"selected\"";
```

### 🟣 BROKEN_ACCESS_CONTROL — `infusionsoft.php:157` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:infusionsoft_handle_stats_adding`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_stats_adding() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['update_stats'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `infusionsoft.php:160` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:infusionsoft_subscribe`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler subscribe() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['subscribe'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `infusionsoft.php:151` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:infusionsoft_clear_stats_single_optin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax clear_stats_single_optin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `infusionsoft.php:990` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `infusionsoft.php:2102` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler duplicate_optin is [ANY-LOGGED-IN? | CRITICAL] with guard=duplicate_option and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `infusionsoft.php:2485` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_new_account is [ANY-LOGGED-IN? | CRITICAL] with guard=add_account and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `infusionsoft.php:2582` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler subscribe is [PUBLIC | HIGH] with guard=subscribe and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `infusionsoft.php:3068` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_stats_adding is [PUBLIC | HIGH] with guard=update_stats and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `infusionsoft.php:979` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler clear_stats_single_optin is [ANY-LOGGED-IN? | HIGH] with guard=infusionsoft_stats_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          infusionsoft-official-opt-in-forms
Version:         2.0.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 0
Root Cause:      value="<?php echo @$_GET["comment"];?>" />
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
