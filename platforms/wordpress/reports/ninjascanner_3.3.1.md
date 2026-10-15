# Vulnerability Scan Report — `ninjascanner` v3.3.1

- Generated: 2026-10-15 22:56:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `666337b10981b3eef6b9ddd5b5e519ccf10d934aaaf42a2075d4e89e860f6682`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 18 |

> Knowledge base has 18 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `lib/ajax_hooks.php:311` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ajax_hooks.php
+++ b/lib/ajax_hooks.php
@@ -311 +311 @@
+// FIX: esc_html( $data['error'] )   /* or esc_attr / wp_kses_post depending on context */
 printf( __('Error: %s', 'ninjascanner'), $data['error']['message'] );
```

### ⚫ OPTIONS_WRITE — `index.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -113 +113 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('nscan_options', $nscan_options );
```

### ⚫ OPTIONS_WRITE — `lib/cli.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/cli.php
+++ b/lib/cli.php
@@ -236 +236 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'nscan_options', $nscan_options );
```

### ⚫ SSRF — `lib/scan.php:1000` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lib/scan.php
+++ b/lib/scan.php
@@ -1000 +1000 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_post( NSCAN_GSB . "?key={$nscan_options['scan_gsb']}", $body );
```

### ⚫ OPTIONS_WRITE — `lib/scan.php:2490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/scan.php
+++ b/lib/scan.php
@@ -2490 +2490 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'nscan_options', $nscan_options );
```

### ⚫ OPTIONS_WRITE — `lib/utils.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$nscan_options)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/utils.php
+++ b/lib/utils.php
@@ -462 +462 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'nscan_options', $nscan_options );
```

### ⚫ OPTIONS_WRITE — `lib/utils.php:501` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/utils.php
+++ b/lib/utils.php
@@ -501 +501 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'nscan_options', $nscan_options );
```

### ⚫ SSRF — `lib/ajax_hooks.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/ajax_hooks.php
+++ b/lib/ajax_hooks.php
@@ -118 +118 @@
+		// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 		$res = wp_remote_post( $url, $request );
```

### ⚫ SSRF — `lib/ajax_hooks.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/ajax_hooks.php
+++ b/lib/ajax_hooks.php
@@ -148 +148 @@
+		// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 		$res = wp_remote_post( $request['url'], $request['args'] );
```

### ⚫ SSRF — `lib/ajax_hooks.php:305` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/ajax_hooks.php
+++ b/lib/ajax_hooks.php
@@ -305 +305 @@
+	// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 	$res = wp_remote_post( NSCAN_GSB . "?key={$_POST['api_key']}", $body);
```

### ⚫ XSS — `lib/tab_premium.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/tab_premium.php
+++ b/lib/tab_premium.php
@@ -38 +38 @@
+		// FIX: esc_html( $res['nscan_err'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="notice-warning notice is-dismissible"><p>'. esc_html( $res['nscan_err'] ) .'</p></div>';
```

### ⚫ XSS — `lib/tab_premium.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/tab_premium.php
+++ b/lib/tab_premium.php
@@ -40 +40 @@
+		// FIX: esc_html( $res['nscan_msg'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="notice-success notice is-dismissible"><p>'. esc_html( $res['nscan_msg'] ) .'</p></div>';
```

### ⚫ BROKEN_ACCESS_CONTROL — `lib/ajax_hooks.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:nscan_fork`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. unauth-ajax handler nscan_ajax_fork() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `lib/scan.php:2436` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis upload: NO-EXT-CHECK in nscan_download_signatures (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `lib/scan.php:2690` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis upload: NO-EXT-CHECK in nscan_various_checks (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `lib/tab_ignored.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in nscan_remove_ignored (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `lib/tab_quarantine.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in nscan_quarantine_select (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `lib/ajax_hooks.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis nonce: handler nscan_ajax_fork is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_nscan_fork and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ninjascanner
Version:         3.3.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 18
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
