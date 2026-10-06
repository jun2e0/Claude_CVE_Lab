# Vulnerability Scan Report — `xspeed` v1.3.7

- Generated: 2026-10-06 22:43:48Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af121b6c1575e42a882a4dac9ec6a73537136ea62e70b87bc1fad6a8e5a07242`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 8 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 10 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/class-migration.php:459` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $source_id)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-migration.php
+++ b/includes/class-migration.php
@@ -459 +459 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $raw ) + allowlist
 $raw = call_user_func( $src['detect'] );
```

### 🟢 RCE — `includes/class-migration.php:465` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $source_id)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-migration.php
+++ b/includes/class-migration.php
@@ -465 +465 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $src['plan'] ) + allowlist
 'patch' => call_user_func( $src['plan'], $raw ),
```

### 🟢 OPTIONS_WRITE — `includes/class-settings-manager.php:481` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-settings-manager.php
+++ b/includes/class-settings-manager.php
@@ -481 +481 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::option_key( $slug ), $stored );
```

### 🟢 OPTIONS_WRITE — `includes/class-settings-manager.php:505` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-settings-manager.php
+++ b/includes/class-settings-manager.php
@@ -505 +505 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OVERRIDE_OPTION, $all );
```

### 🟢 OPTIONS_WRITE — `includes/class-settings-manager.php:927` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $input)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-settings-manager.php
+++ b/includes/class-settings-manager.php
@@ -927 +927 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::option_key( $slug ), $stored );
```

### 🟢 OPTIONS_WRITE — `includes/class-settings-manager.php:1003` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $input)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-settings-manager.php
+++ b/includes/class-settings-manager.php
@@ -1003 +1003 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::option_key( $slug ), array_merge( $row, $carry ) );
```

### 🟢 HEADER_INJECTION — `includes/modules/Mcp/McpModule.php:1481` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/McpModule.php
+++ b/includes/modules/Mcp/McpModule.php
@@ -1481 +1481 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Cache-Control', 'no-store' );
```

### 🟢 HEADER_INJECTION — `includes/modules/Mcp/McpModule.php:1485` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/McpModule.php
+++ b/includes/modules/Mcp/McpModule.php
@@ -1485 +1485 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Cache-Control', 'no-store' );
```

### 🟢 RCE — `includes/modules/Mcp/Mcp_Tools.php:1082` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args/$name)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/Mcp_Tools.php
+++ b/includes/modules/Mcp/Mcp_Tools.php
@@ -1082 +1082 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func( $catalog[ $name ]['handler'], $args );
```

### 🟢 OPTIONS_WRITE — `includes/modules/Mcp/Mcp_Tools.php:1990` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $token)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/Mcp_Tools.php
+++ b/includes/modules/Mcp/Mcp_Tools.php
@@ -1990 +1990 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option( $key );
```

### ⚪ OPEN_REDIRECT — `includes/modules/Mcp/McpModule.php:1605` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/McpModule.php
+++ b/includes/modules/Mcp/McpModule.php
@@ -1605 +1605 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $args, home_url() ) )
 		wp_redirect( add_query_arg( $args, $redirect_uri ) ); // phpcs:ignore WordPress.Security.SafeRedirect -- validated OAuth redirect_uri.
```

### ⚪ OPEN_REDIRECT — `includes/modules/Mcp/McpModule.php:1618` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/McpModule.php
+++ b/includes/modules/Mcp/McpModule.php
@@ -1618 +1618 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $args, home_url() ) )
 		wp_redirect( add_query_arg( array_map( 'rawurlencode', $args ), $redirect_uri ) ); // phpcs:ignore WordPress.Security.SafeRedirect -- validated OAuth redirect_uri.
```

### 🔶 FILE_UPLOAD — `includes/advanced-cache.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in @file:includes\advanced-cache.php (reach=?) - denies ? | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php,php5

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/class-cache.php:2923` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in store_static (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-cache.php:8907` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=xspeed_page_cache_ownership_receipt, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-server.php:160` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-settings.php:197` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-usage-tracker.php:479` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/Mcp/Mcp_OAuth.php:897` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/Migration/MigrationModule.php:897` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\modules\Mcp\McpModule.php:1112` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::NS /mcp -> rest_mcp`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::NS /mcp reaches rest_mcp() with NO authorization guard, and that path touches handle() -> purge_url() -> run() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/modules/Mcp/McpModule.php:767` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/McpModule.php
+++ b/includes/modules/Mcp/McpModule.php
@@ -767 +767 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body  = json_decode( (string) file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `includes/modules/Mcp/McpModule.php:812` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/McpModule.php
+++ b/includes/modules/Mcp/McpModule.php
@@ -812 +812 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request->set_body( file_get_contents( 'php://input' ) );
```

### ⚫ XSS — `includes/modules/Mcp/McpModule.php:1672` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/modules/Mcp/McpModule.php
+++ b/includes/modules/Mcp/McpModule.php
@@ -1672 +1672 @@
+		// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" name="_xspeed_oauth_nonce" value="' . esc_attr( $nonce ) . '" />';
```

---

```
======================================
Round Summary

Target:          xspeed
Version:         1.3.7
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      21  FalsePositives(x-verified): 3
Root Cause:      $raw = call_user_func( $src['detect'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
