# Vulnerability Scan Report — `toocheke-companion` v2.11

- Generated: 2026-07-26 04:27:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20a7ecda93aba98894d557e7da45a500aca8656fc834c226e5030dfe843f8f4a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 26 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/class-toocheke-image-access-protection.php:372` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-image-access-protection.php
+++ b/inc/class-toocheke-image-access-protection.php
@@ -372 +372 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->filesystem()->get_contents($real_path);
```

### 🔵 LFI — `inc/class-toocheke-companion-metaboxes.php:694` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-metaboxes.php
+++ b/inc/class-toocheke-companion-metaboxes.php
@@ -694 +694 @@
+                        // FIX: use an allowlist; validate_file($upload) and restrict to a known base dir
                         $upload = wp_upload_bits($_FILES['comic_audio']['name'], null, file_get_contents($_FILES['comic_audio']['tmp_name']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `toocheke-companion.php:324` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:toocheke_record_post_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler toocheke_ajax_record_post_view() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['toocheke-record-view'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `toocheke-companion.php:287` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:toocheke_process_like`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax toocheke_process_like() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `toocheke-companion.php:323` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:toocheke_record_post_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax toocheke_ajax_record_post_view() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-toocheke-companion-notifications.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:toocheke_notify_update_prefs`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler toocheke_notifications_ajax_update_prefs() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['toocheke_notify_public_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-toocheke-companion-notifications.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:toocheke_notify_update_prefs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax toocheke_notifications_ajax_update_prefs() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/class-toocheke-companion-bluesky.php:768` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-bluesky.php
+++ b/inc/class-toocheke-companion-bluesky.php
@@ -768 +768 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(TOOCHEKE_BLUESKY_API_BASE . 'com.atproto.server.createSession', [
```

### ⚫ SSRF — `inc/class-toocheke-companion-notifications.php:667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-notifications.php
+++ b/inc/class-toocheke-companion-notifications.php
@@ -667 +667 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(TOOCHEKE_TURNSTILE_VERIFY_URL, [
```

### ⚫ OPEN_REDIRECT — `inc/class-toocheke-companion-likes.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-likes.php
+++ b/inc/class-toocheke-companion-likes.php
@@ -206 +206 @@
+                            // FIX: wp_safe_redirect( wp_validate_redirect( $post_id, home_url() ) )
                             wp_redirect(get_permalink($post_id));
```

### ⚫ XSS — `inc/class-toocheke-companion-metaboxes.php:947` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-metaboxes.php
+++ b/inc/class-toocheke-companion-metaboxes.php
@@ -947 +947 @@
+            // FIX: esc_html( $series_bg_color )   /* or esc_attr / wp_kses_post depending on context */
             <input class="color_field" type="hidden" name="series_bg_color" value="<?php echo esc_attr($series_bg_color); ?>" />
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -169 +169 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'comic_display_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -174 +174 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'ordering_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -179 +179 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'comic_archive_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -184 +184 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'navigation_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -189 +189 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'social_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -194 +194 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'support_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -199 +199 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'analytics_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -204 +204 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'top_ten_comics_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -209 +209 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'series_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -214 +214 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'comic_discussion_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -219 +219 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'blog_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -224 +224 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'age_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -229 +229 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'language_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -234 +234 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'comic_images_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -239 +239 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'rss_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -243 +243 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'comicscout_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -248 +248 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 class="nav-tab <?php echo esc_attr($active_tab == 'bluesky_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -254 +254 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab <?php echo esc_attr($active_tab == 'buy_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -259 +259 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab <?php echo esc_attr($active_tab == 'sponsor_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -264 +264 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab <?php echo esc_attr($active_tab == 'notification_options' ? 'nav-tab-active' : ''); ?>">
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -279 +279 @@
+                        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="?page=toocheke-options-page&tab=<?php echo esc_attr($active_tab); ?>&subsection=<?php echo esc_attr($sub_slug); ?>"
```

### ⚫ XSS — `inc/class-toocheke-companion-settings-page.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-toocheke-companion-settings-page.php
+++ b/inc/class-toocheke-companion-settings-page.php
@@ -352 +352 @@
+            // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
             <form method="post" action="<?php echo esc_url(add_query_arg(array_filter(['tab' => $active_tab, 'subsection' => $active_subsection]), admin_url('options.php'))); ?>">
```

---

```
======================================
Round Summary

Target:          toocheke-companion
Version:         2.11
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 26
Root Cause:      echo $this->filesystem()->get_contents($real_path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
