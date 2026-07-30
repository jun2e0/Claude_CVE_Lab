# Vulnerability Scan Report — `patchstack` v2.3.7

- Generated: 2026-07-30 10:28:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db9b9a2d508f7c812a611550a72fd3ee106cdb899d4a7604782c0eca541c6e63`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 9 |

> Knowledge base has 16 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/patchstack/src/Extensions/WordPress/Extension.php:280` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/lib/patchstack/src/Extensions/WordPress/Extension.php
+++ b/lib/patchstack/src/Extensions/WordPress/Extension.php
@@ -280 +280 @@
+                        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                         if (count($_POST) > 0 && strpos(strtolower(print_r($_POST, true)), $val) !== false) {
```

### 🟠 XSS — `lib/patchstack/src/Extensions/WordPress/Extension.php:284` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/lib/patchstack/src/Extensions/WordPress/Extension.php
+++ b/lib/patchstack/src/Extensions/WordPress/Extension.php
@@ -284 +284 @@
+                        // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                         if (count($_GET) > 0 && strpos(strtolower(print_r($_GET, true)), $val) !== false) {
```

### ⚪ OPTIONS_WRITE — `includes/listener.php:236` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/listener.php
+++ b/includes/listener.php
@@ -236 +236 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'patchstack_basic_firewall', $state == 1 ? 0 : 1, true );
```

### ⚪ SQLI — `includes/listener.php:720` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/listener.php
+++ b/includes/listener.php
@@ -720 +720 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->get_results(
```

### ⚪ SQLI — `includes/listener.php:735` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/listener.php
+++ b/includes/listener.php
@@ -735 +735 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->get_results(
```

### ⚪ OPTIONS_WRITE — `includes/listener.php:741` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/listener.php
+++ b/includes/listener.php
@@ -741 +741 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'patchstack_login_whitelist', $this->get_option( 'patchstack_login_whitelist', '' ) . "\n" . $result[0]->ip );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:patchstack_activate_license`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax activate_license() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `lib/patchstack/src/Request.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/patchstack/src/Request.php
+++ b/lib/patchstack/src/Request.php
@@ -92 +92 @@
+                // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                 $data = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/patchstack/src/Request.php:584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/patchstack/src/Request.php
+++ b/lib/patchstack/src/Request.php
@@ -584 +584 @@
+        // FIX: use an allowlist; validate_file($rulesRawPost) and restrict to a known base dir
         $rulesRawPost = @file_get_contents('php://input');
```

### ⚫ SSRF — `includes/hardening.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hardening.php
+++ b/includes/hardening.php
@@ -290 +290 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', $args );
```

### ⚫ SQLI — `includes/listener.php:632` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/listener.php
+++ b/includes/listener.php
@@ -632 +632 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'UPDATE ' . $wpdb->prefix . 'patchstack_firewall_log SET apply_ban = 0 WHERE ip = %s', [ $_POST['patchstack_ip'] ] ) );
```

### ⚫ XSS — `includes/views/access-denied-ap.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/access-denied-ap.php
+++ b/includes/views/access-denied-ap.php
@@ -25 +25 @@
+                        // FIX: esc_html( $_SERVER['SERVER_PORT'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?php echo htmlentities( 'http' . ( ( $_SERVER['SERVER_PORT'] == 443 ) ? 's://' : '://' ) . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'], ENT_QUOTES ); ?>" readonly>
```

### ⚫ XSS — `includes/views/access-denied-login.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/access-denied-login.php
+++ b/includes/views/access-denied-login.php
@@ -25 +25 @@
+                        // FIX: esc_html( $_SERVER['SERVER_PORT'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?php echo esc_url( 'http' . ( ( $_SERVER['SERVER_PORT'] == 443 ) ? 's://' : '://' ) . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] ); ?>" readonly>
```

### ⚫ XSS — `includes/views/access-denied.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/access-denied.php
+++ b/includes/views/access-denied.php
@@ -25 +25 @@
+                        // FIX: esc_html( $_SERVER['SERVER_PORT'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?php echo esc_url( 'http' . ( ( $_SERVER['SERVER_PORT'] == 443 ) ? 's://' : '://' ) . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] ); ?>" readonly>
```

### ⚫ XSS — `includes/views/pages/multisite-table.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/pages/multisite-table.php
+++ b/includes/views/pages/multisite-table.php
@@ -15 +15 @@
+			// FIX: esc_html( $site )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="notice notice-success inline" style="margin: 20px 0 0 0;"><p><strong>The database migration has been re-run for the site: ' . esc_url( $site->siteurl ) . '</strong></p></div>';
```

### ⚫ XSS — `includes/views/pages/multisite-table.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/pages/multisite-table.php
+++ b/includes/views/pages/multisite-table.php
@@ -29 +29 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          patchstack
Version:         2.3.7
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 9
Root Cause:      if (count($_POST) > 0 && strpos(strtolower(print_r($_POST, true)), $val) !== fal
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
