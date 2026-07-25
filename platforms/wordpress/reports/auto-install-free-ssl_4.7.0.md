# Vulnerability Scan Report — `auto-install-free-ssl` v4.7.0

- Generated: 2026-07-25 13:48:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `950baca9d2e3d71861c32712df41468198a1be7a8ff6237e7f557ec0d211eebf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 11 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 6 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `FreeSSLAuto/src/Acme/AcmeV2.php:123` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Acme/AcmeV2.php
+++ b/FreeSSLAuto/src/Acme/AcmeV2.php
@@ -123 +123 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
                 wp_redirect( $redirect_url );
```

### 🟠 OPEN_REDIRECT — `FreeSSLAuto/src/Admin/ForceSSL.php:163` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/ForceSSL.php
+++ b/FreeSSLAuto/src/Admin/ForceSSL.php
@@ -163 +163 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
             wp_redirect( $redirect_url, 301 );
```

### 🟠 XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:994` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches short_echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -994 +994 @@
+            // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=aifs_generate_ssl_manually" class="nav-tab <?php if($tab===null):?>nav-tab-active<?php endif; ?>"><?= __( "HTTP-01", 'auto-install-free-ssl' ) ?></a>
```

### 🟠 XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:995` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches short_echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -995 +995 @@
+            // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=aifs_generate_ssl_manually&tab=dns-01" class="nav-tab <?php if($tab==='dns-01'):?>nav-tab-active<?php endif; ?>"><?= __( "DNS-01", 'auto-install-free-ssl' ) ?></a>
```

### 🟠 XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:1037` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -1037 +1037 @@
+	                // FIX: esc_html( $file_url )   /* or esc_attr / wp_kses_post depending on context */
 	                echo "<a href='" . $file_url . $domain . "'><span class='dashicons dashicons-download'></span>&nbsp;" . __( "Challenge File", 'auto-install-free-ssl' ) . " $n</a>";
```

### 🟠 LFI — `FreeSSLAuto/src/Admin/HomeOptions.php:106` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/HomeOptions.php
+++ b/FreeSSLAuto/src/Admin/HomeOptions.php
@@ -106 +106 @@
+            // FIX: use an allowlist; validate_file($cert_array) and restrict to a known base dir
             $cert_array = openssl_x509_parse( openssl_x509_read( file_get_contents( $certificate ) ) );
```

### 🟠 XSS — `FreeSSLAuto/src/Admin/HomeOptions.php:269` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/HomeOptions.php
+++ b/FreeSSLAuto/src/Admin/HomeOptions.php
@@ -269 +269 @@
+            // FIX: esc_html( $free )   /* or esc_attr / wp_kses_post depending on context */
             echo $free;
```

### 🟠 XSS — `FreeSSLAuto/src/Admin/HomeOptions.php:707` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/HomeOptions.php
+++ b/FreeSSLAuto/src/Admin/HomeOptions.php
@@ -707 +707 @@
+        // FIX: esc_html( $free )   /* or esc_attr / wp_kses_post depending on context */
         echo $free;
```

### 🟠 XSS — `FreeSSLAuto/src/Admin/HomeOptions.php:712` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/HomeOptions.php
+++ b/FreeSSLAuto/src/Admin/HomeOptions.php
@@ -712 +712 @@
+        // FIX: esc_html( $pro )   /* or esc_attr / wp_kses_post depending on context */
         echo $pro;
```

### 🟠 XSS — `FreeSSLAuto/src/Admin/HomeOptions.php:717` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/HomeOptions.php
+++ b/FreeSSLAuto/src/Admin/HomeOptions.php
@@ -717 +717 @@
+        // FIX: esc_html( $pro_unlimited )   /* or esc_attr / wp_kses_post depending on context */
         echo $pro_unlimited;
```

### 🟠 XSS — `FreeSSLAuto/src/Admin/Log.php:162` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/Log.php
+++ b/FreeSSLAuto/src/Admin/Log.php
@@ -162 +162 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace( "</pre>", "</code></pre>", $text );
```

### 🟢 PATH_TRAVERSAL — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:1196` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -1196 +1196 @@
+// FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
 file_put_contents($file_path, $file_content);
```

### 🔵 OPEN_REDIRECT — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:1350` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -1350 +1350 @@
+	                // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 	                wp_redirect($redirect_url);
```

### 🔵 OPEN_REDIRECT — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:1397` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -1397 +1397 @@
+					    // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 					    wp_redirect($redirect_url);
```

### 🔵 OPEN_REDIRECT — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:1438` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -1438 +1438 @@
+				    // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 				    wp_redirect($redirect_url);
```

### 🔵 OPEN_REDIRECT — `FreeSSLAuto/src/Admin/HomeOptions.php:804` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/HomeOptions.php
+++ b/FreeSSLAuto/src/Admin/HomeOptions.php
@@ -804 +804 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
                 wp_redirect( $this->factory->upgrade_url( $coupon_code, "checkout=true&plan_id=17218&plan_name=pro&billing_cycle=annual&pricing_id=19386" . (( $coupon_code ? "&hide_coupon=true&currency=usd" : "&currency=usd" )) ) );
```

### 🔵 OPEN_REDIRECT — `FreeSSLAuto/src/Admin/HomeOptions.php:814` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/HomeOptions.php
+++ b/FreeSSLAuto/src/Admin/HomeOptions.php
@@ -814 +814 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
                     wp_redirect( $this->factory->upgrade_url( $coupon_code, "checkout=true&plan_id=17218&plan_name=pro&billing_cycle=annual&pricing_id=19771" . (( $coupon_code ? "&hide_coupon=true&currency=usd" : "&currency=usd" )) ) );
```

### 🔵 LFI — `FreeSSLAuto/src/Admin/Log.php:160` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/Log.php
+++ b/FreeSSLAuto/src/Admin/Log.php
@@ -160 +160 @@
+                                        // FIX: use an allowlist; validate_file($text) and restrict to a known base dir
                                         $text = str_replace( "\n", "<br />", file_get_contents( $file_path ) );
```

### ⚪ XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:202` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -202 +202 @@
+		            // FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 		            echo "<strong>Oops!!<br /><br />" . sprintf( __( "Your WordPress website is hosted on a local server (localhost): %s", 'auto-install-free-ssl' ), $domain );
```

### ⚪ XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:225` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -225 +225 @@
+		                // FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 		                echo "<li>Replace this IP address (" . $domain . ") with the domain name from all database tables using a plugin like 'Better Search Replace'.</li>";
```

### ⚪ XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:228` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -228 +228 @@
+		                // FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 		                echo "<li>If the domain name mentioned in steps 2 and 3 is different from '" . $domain . "', replace '" . $domain . "' with that new domain name across all database tables using a plugin like 'Better Search Replace'.</li>";
```

### ⚪ XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:245` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -245 +245 @@
+		            // FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 		            echo '<strong>Oops!!<br /><br />' . sprintf( __( "Your WordPress website is hosted directly on the IP address: %s", 'auto-install-free-ssl' ), $domain ) . '</strong>';
```

### ⚪ XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:254` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -254 +254 @@
+		            // FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 		            echo "<li>Associate the domain name with this IP address (" . $domain . "), i.e., set A record.</li>";
```

### ⚪ XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:256` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -256 +256 @@
+		            // FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 		            echo "<li>Replace this IP address (" . $domain . ") with the domain name from all database tables using a plugin like 'Better Search Replace'.</li>";
```

### ⚪ OPEN_REDIRECT — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:944` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -944 +944 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 						wp_redirect($redirect_url);
```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### ⚫ XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:1045` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -1045 +1045 @@
+		        // FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 		        echo "<strong>$domain</strong><br />";
```

### ⚫ XSS — `FreeSSLAuto/src/Admin/GenerateSSLmanually.php:1128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
+++ b/FreeSSLAuto/src/Admin/GenerateSSLmanually.php
@@ -1128 +1128 @@
+		        // FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 		        echo "<strong>$domain</strong><br />";
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

---

```
======================================
Round Summary

Target:          auto-install-free-ssl
Version:         4.7.0
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      25  FalsePositives(x-verified): 13
Root Cause:      wp_redirect( $redirect_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
