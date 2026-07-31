# Vulnerability Scan Report — `ninjafirewall` v4.8.8

- Generated: 2026-07-31 07:25:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5fcfa95005d4c031c799effb8d8b452b82b68f649d86b3545836db5a8cee5603`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 20 |

> Knowledge base has 20 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `lib/settings_dashboard_statistics.php:38` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/settings_dashboard_statistics.php
+++ b/lib/settings_dashboard_statistics.php
@@ -38 +38 @@
+// FIX: use an allowlist; validate_file($nfw_stat) and restrict to a known base dir
 $nfw_stat = file_get_contents( $stat_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES );
```

### 🟡 LFI — `lib/settings_dashboard_statistics.php:47` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/settings_dashboard_statistics.php
+++ b/lib/settings_dashboard_statistics.php
@@ -47 +47 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 $fh = @fopen( $log_file, 'r', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES );
```

### 🟢 OPTIONS_WRITE — `lib/helpers.php:1214` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/lib/helpers.php
+++ b/lib/helpers.php
@@ -1214 +1214 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( $option, $new_value );
```

### ⚪ FILE_DELETE — `lib/class-nfw-session.php:166` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/class-nfw-session.php
+++ b/lib/class-nfw-session.php
@@ -166 +166 @@
+					// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 					unlink( self::$session_dir .'/sess_'. sha1( self::$session_id ) );
```

## Cross-verified false positives

### ⚫ LFI — `lib/firewall.php:864` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/firewall.php
+++ b/lib/firewall.php
@@ -864 +864 @@
+					// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 					@$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/firewall.php:973` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/firewall.php
+++ b/lib/firewall.php
@@ -973 +973 @@
+					// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 					@$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' );
```

### ⚫ XSS — `lib/settings_dashboard_statistics.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/lib/settings_dashboard_statistics.php
+++ b/lib/settings_dashboard_statistics.php
@@ -95 +95 @@
+			// FIX: esc_html( $statx )   /* or esc_attr / wp_kses_post depending on context */
 			<td style="vertical-align: middle;"><?php echo summary_stats_combo( $statx ) ?></td>
```

### ⚫ LFI — `lib/class-import-export.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/class-import-export.php
+++ b/lib/class-import-export.php
@@ -32 +32 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = file_get_contents( $file );
```

### ⚫ PATH_TRAVERSAL — `lib/settings_login_protection.php:509` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/lib/settings_login_protection.php
+++ b/lib/settings_login_protection.php
@@ -509 +509 @@
+// FIX: sanitize_file_name( basename( $fh ) ) + base-dir containment check
 fwrite( $fh, $data );
```

### ⚫ PATH_TRAVERSAL — `lib/settings_monitoring_file_check.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $snapdir/$snapexclude)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/lib/settings_monitoring_file_check.php
+++ b/lib/settings_monitoring_file_check.php
@@ -564 +564 @@
+// FIX: sanitize_file_name( basename( $fh ) ) + base-dir containment check
 fwrite($fh, $full_path . '::' . sprintf ("%04o", $file_stat['mode'] & 0777) . ':' . $file_stat['uid'] . ':' .
```

### ⚫ LFI — `lib/class-nfw-session.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/class-nfw-session.php
+++ b/lib/class-nfw-session.php
@@ -72 +72 @@
+						// FIX: use an allowlist; validate_file($session_dir) and restrict to a known base dir
 						file_get_contents( self::$session_dir .'/sess_'. sha1( self::$session_id ) ),
```

### ⚫ PATH_TRAVERSAL — `lib/class-nfw-session.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/class-nfw-session.php
+++ b/lib/class-nfw-session.php
@@ -92 +92 @@
+		// FIX: sanitize_file_name( basename( $session_dir ) ) + base-dir containment check
 		file_put_contents( self::$session_dir .'/sess_'. sha1( self::$session_id ), '[]');
```

### ⚫ HEADER_INJECTION — `lib/class-nfw-session.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/class-nfw-session.php
+++ b/lib/class-nfw-session.php
@@ -108 +108 @@
+			// FIX: strip CR/LF and sanitize before header( $SESSION_NAME )
 			setcookie( self::$SESSION_NAME, self::$session_id, [
```

### ⚫ PATH_TRAVERSAL — `lib/class-nfw-session.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/class-nfw-session.php
+++ b/lib/class-nfw-session.php
@@ -166 +166 @@
+					// FIX: sanitize_file_name( basename( $session_dir ) ) + base-dir containment check
 					unlink( self::$session_dir .'/sess_'. sha1( self::$session_id ) );
```

### ⚫ LFI — `lib/firewall.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/firewall.php
+++ b/lib/firewall.php
@@ -328 +328 @@
+			// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 			@$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/helpers.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/helpers.php
+++ b/lib/helpers.php
@@ -679 +679 @@
+					// FIX: use an allowlist; validate_file($bd_data) and restrict to a known base dir
 					$bd_data = json_encode( file_get_contents( $path .'/bf_conf.php') );
```

### ⚫ PATH_TRAVERSAL — `lib/helpers.php:687` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/helpers.php
+++ b/lib/helpers.php
@@ -687 +687 @@
+				// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 				@file_put_contents( "$path/$file", '<?php exit; ?>B' . base64_encode( $data ), LOCK_EX );
```

### ⚫ LFI — `lib/helpers.php:709` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/helpers.php
+++ b/lib/helpers.php
@@ -709 +709 @@
+			// FIX: use an allowlist; validate_file($bd_data) and restrict to a known base dir
 			$bd_data = json_encode( file_get_contents( $path .'/bf_conf.php') );
```

### ⚫ PATH_TRAVERSAL — `lib/helpers.php:717` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/helpers.php
+++ b/lib/helpers.php
@@ -717 +717 @@
+		// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 		@file_put_contents( "$path/$file", '<?php exit; ?>B' . base64_encode( $data ), LOCK_EX );
```

### ⚫ XSS — `lib/settings_event_notifications.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings_event_notifications.php
+++ b/lib/settings_event_notifications.php
@@ -234 +234 @@
+			// FIX: esc_html( $nfw_options['alert_sa_only'] )   /* or esc_attr / wp_kses_post depending on context */
 			<p><label><input type="radio" name="nfw_options[alert_sa_only]" value="3"<?php checked( $nfw_options['alert_sa_only'], 3) ?> onclick="ac_radio_toogle(1,'alert_multirec');" />&nbsp;<?php _e('Other(s):', 'ninjafirewall') ?> </label><input class="regular-text" type="text" name="nfw_options[alert_multirec]" size="45" maxlength="250" value="<?php echo esc_attr( $tmp_email ); ?>" <?php disabled($tmp_email, '') ?>></p>
```

### ⚫ XSS — `lib/settings_firewall_policies.php:1197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings_firewall_policies.php
+++ b/lib/settings_firewall_policies.php
@@ -1197 +1197 @@
+	// FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="tab" id="tab-selected" value="<?php echo htmlspecialchars( $_REQUEST['tab']  ) ?>" />
```

### ⚫ XSS — `lib/settings_logs_firewall_log.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings_logs_firewall_log.php
+++ b/lib/settings_logs_firewall_log.php
@@ -162 +162 @@
+						// FIX: esc_html( $data['err_msg'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo esc_textarea( "\n\n > {$data['err_msg']}" );
```

### ⚫ XSS — `lib/settings_logs_live_log.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings_logs_live_log.php
+++ b/lib/settings_logs_live_log.php
@@ -193 +193 @@
+				// FIX: esc_html( $lr_disabled )   /* or esc_attr / wp_kses_post depending on context */
 				<input <?php echo $lr_disabled; ?>type="text" id="lr-disabled" class="regular-text" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" name="liverulespath" value="<?php echo esc_attr( $liverulespath ) ?>" placeholder="<?php esc_attr_e('e.g.,', 'ninjafirewall') ?> /blog <?php esc_attr_e('or', 'ninjafirewall') ?> admin.php <?php esc_attr_e('or', 'ninjafirewall') ?> index.php,/blog" />
```

### ⚫ XSS — `lib/settings_monitoring_file_guard.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings_monitoring_file_guard.php
+++ b/lib/settings_monitoring_file_guard.php
@@ -89 +89 @@
+				// FIX: esc_html( $fg_exclude )   /* or esc_attr / wp_kses_post depending on context */
 				<td><input class="large-text" type="text" maxlength="255" name="nfw_options[fg_exclude]" value="<?php echo htmlspecialchars( $fg_exclude ); ?>" placeholder="<?php _e('e.g.,', 'ninjafirewall') ?> /foo/bar/cache/ <?php _e('or', 'ninjafirewall') ?> /cache/" /><br /><span class="description"><?php _e('Full or partial case-sensitive string(s), max. 255 characters. Multiple values must be comma-separated', 'ninjafirewall') ?> (<code>,</code>).</span></td>
```

---

```
======================================
Round Summary

Target:          ninjafirewall
Version:         4.8.8
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 20
Root Cause:      $nfw_stat = file_get_contents( $stat_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMP
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
