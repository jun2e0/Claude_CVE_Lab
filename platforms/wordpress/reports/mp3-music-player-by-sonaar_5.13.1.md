# Vulnerability Scan Report — `mp3-music-player-by-sonaar` v5.13.1

- Generated: 2026-07-26 07:32:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `808deab2089efa9a35d7cdca862b148cd824f781d7bfe546db0190dd7ac26982`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `sonaar-music.php:170` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sonaar-music.php
+++ b/sonaar-music.php
@@ -170 +170 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo   $response   ;
```

### 🟡 DESERIALIZE — `admin/partials/srmp3_options_importer.php:110` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/srmp3_options_importer.php
+++ b/admin/partials/srmp3_options_importer.php
@@ -110 +110 @@
+// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 $value = maybe_unserialize( $value );
```

### 🔵 LFI — `admin/partials/srmp3_options_importer.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/srmp3_options_importer.php
+++ b/admin/partials/srmp3_options_importer.php
@@ -54 +54 @@
+      // FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
       $file_contents = file_get_contents( $_FILES[ 'import' ][ 'tmp_name' ] );
```

### 🔵 XSS — `admin/partials/srmp3_options_importer.php:65` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/srmp3_options_importer.php
+++ b/admin/partials/srmp3_options_importer.php
@@ -65 +65 @@
+        // FIX: esc_html( $_FILES )   /* or esc_attr / wp_kses_post depending on context */
         print_r( $_FILES );
```

### 🔵 HEADER_INJECTION — `admin/partials/srmp3_options_importer.php:126` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/srmp3_options_importer.php
+++ b/admin/partials/srmp3_options_importer.php
@@ -126 +126 @@
+        // FIX: strip CR/LF and sanitize before header( $filename )
         header( "Content-Disposition: attachment; filename=$filename" );
```

### 🔵 LFI — `admin/partials/srmp3_templates_importer.php:273` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/srmp3_templates_importer.php
+++ b/admin/partials/srmp3_templates_importer.php
@@ -273 +273 @@
+  // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
   $fileContent = file_get_contents($filename);
```

### 🔵 LFI — `admin/partials/srmp3_templates_shortcode_importer.php:270` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/srmp3_templates_shortcode_importer.php
+++ b/admin/partials/srmp3_templates_shortcode_importer.php
@@ -270 +270 @@
+      // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
       $fileContent = file_get_contents($filename);
```

### 🟣 BROKEN_ACCESS_CONTROL — `sonaar-music.php:135` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:load_post_by_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler load_post_by_ajax_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sonaar_music_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sonaar-music.php:225` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:load_lyrics_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler load_lyrics_ajax_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sonaar_music_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-sonaar-music-admin.php:6500` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-sonaar-music-admin.php
+++ b/admin/class-sonaar-music-admin.php
@@ -6500 +6500 @@
+                        // FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="nav-tab<?php if ( $current_tab === $option_key ) : ?> nav-tab-active<?php endif; ?>" href="<?php echo esc_url( add_query_arg( 'page', $option_key, admin_url( 'admin.php' ) ) ); ?>"><?php echo wp_kses( $tab_data['title'],  array(
```

### ⚫ OPEN_REDIRECT — `admin/class-sonaar-music-setup-wizard.php:762` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-sonaar-music-setup-wizard.php
+++ b/admin/class-sonaar-music-setup-wizard.php
@@ -762 +762 @@
+                                // FIX: wp_safe_redirect( wp_validate_redirect( $_POST['redirect_url'], home_url() ) )
                                 wp_redirect(esc_url_raw($_POST['redirect_url']));
```

---

```
======================================
Round Summary

Target:          mp3-music-player-by-sonaar
Version:         5.13.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 2
Root Cause:      echo   $response   ;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
