# Vulnerability Scan Report — `automatic-domain-changer` v3.0.1

- Generated: 2026-08-03 02:39:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `88cbfd5db8403b25bf11591e2d99b177223302d1ea23f4ed74ad05793aef302f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Domain/Backup/PhpBackup.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/src/Domain/Backup/PhpBackup.php
+++ b/src/Domain/Backup/PhpBackup.php
@@ -32 +32 @@
+		// FIX: esc_html( $drop_template )   /* or esc_attr / wp_kses_post depending on context */
 		$drop_template = 'if (isset($_GET["drop"])) { $wpdb->query("DROP TABLE IF EXISTS `%T%`;"); if ($wpdb->last_error) die("Query failed"); }' . PHP_EOL;
```

### 🟠 SQLI — `src/Domain/Backup/PhpBackup.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/src/Domain/Backup/PhpBackup.php
+++ b/src/Domain/Backup/PhpBackup.php
@@ -32 +32 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $drop_template )   /* never interpolate raw */
 		$drop_template = 'if (isset($_GET["drop"])) { $wpdb->query("DROP TABLE IF EXISTS `%T%`;"); if ($wpdb->last_error) die("Query failed"); }' . PHP_EOL;
```

### 🟠 XSS — `src/Domain/Backup/PhpBackup.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Domain/Backup/PhpBackup.php
+++ b/src/Domain/Backup/PhpBackup.php
@@ -43 +43 @@
+				// FIX: esc_html( $ident )   /* or esc_attr / wp_kses_post depending on context */
 				echo str_replace( '%T%', $ident, $drop_template );
```

### 🔵 OPTIONS_WRITE — `src/Admin/SettingsPage.php:104` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPage.php
+++ b/src/Admin/SettingsPage.php
@@ -104 +104 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'auto_domain_change-https', ! empty( $_POST['https-domain'] ) );
```

### 🔵 OPTIONS_WRITE — `src/Admin/SettingsPage.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPage.php
+++ b/src/Admin/SettingsPage.php
@@ -105 +105 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'auto_domain_change-www', ! empty( $_POST['www-domain'] ) );
```

---

```
======================================
Round Summary

Target:          automatic-domain-changer
Version:         3.0.1
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $drop_template = 'if (isset($_GET["drop"])) { $wpdb->query("DROP TABLE IF EXISTS
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
