# Vulnerability Scan Report — `mystickyelements` v2.3.8

- Generated: 2026-07-23 13:38:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `02817f3e3f03f4860e77fc2c3f70abb91008afb50355437ab2821a10e48890a5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 65 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-email-signup.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sticky_element_update_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mystickyelements-front.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mystickyelements_contact_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mystickyelements_contact_form() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mystickyelements'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mystickyelements-front.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mystickyelements_contact_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mystickyelements_contact_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/email-signup.php:383` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/email-signup.php
+++ b/admin/email-signup.php
@@ -383 +383 @@
-                <input type="email" value="<?php echo esc_attr($email) ?>" name="mse_update_email" id="mse_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'mystickyelements') ?>" required>  
+                // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
+                <input type="email" value="<?php echo esc_attr($email) ?>" name="mse_update_email" id="mse_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'mystickyelements') ?>" required>
```

### ⚫ XSS — `admin/stickyelements-settings.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/stickyelements-settings.php
+++ b/admin/stickyelements-settings.php
@@ -5 +5 @@
+// FIX: esc_html( $mystickyelement_class )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wrap mystickyelement-wrap <?php echo esc_attr($mystickyelement_class); ?>">
```

### ⚫ XSS — `mystickyelements-admin.php:1022` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1022 +1022 @@
+                // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                 <div id="social-channel-<?php echo esc_attr($social_channel); ?>" class="social-channels-item"
```

### ⚫ XSS — `mystickyelements-admin.php:1023` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1023 +1023 @@
+                     // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                      data-slug="<?php echo esc_attr($social_channel); ?>">
```

### ⚫ XSS — `mystickyelements-admin.php:1028` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1028 +1028 @@
+							// FIX: esc_html( $channel_class )   /* or esc_attr / wp_kses_post depending on context */
 							<span class="social-channels-list <?php echo esc_attr($channel_class);?> social-<?php echo esc_attr($social_channel); ?> social-<?php echo esc_attr($channel_type); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1067` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1067 +1067 @@
+                                 // FIX: esc_html( $social_channels_list['number_validation'] )   /* or esc_attr / wp_kses_post depending on context */
                                  <textarea  class="mystickyelement-social-links-input<?php if (isset($social_channels_list['number_validation']) && $social_channels_list['number_validation'] == 1) : ?> mystickyelement-social-text-input<?php endif; ?>" name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][text]" rows="3" cols="50" placeholder="<?php echo esc_attr($social_channels_list['placeholder']) ?>"><?php echo esc_attr(stripslashes($social_channel_value['text'])); ?></textarea>
```

### ⚫ XSS — `mystickyelements-admin.php:1072` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1072 +1072 @@
+                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                    name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][text]"
```

### ⚫ XSS — `mystickyelements-admin.php:1089` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1089 +1089 @@
+                                               // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][desktop]"
```

### ⚫ XSS — `mystickyelements-admin.php:1090` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1090 +1090 @@
+                                               // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                data-social-channel-view="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1092` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1092 +1092 @@
+                                               // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                id="social_channel_<?php echo esc_attr($social_channel); ?>_desktop" <?php checked(@$social_channel_value['desktop'], '1'); ?> />&nbsp
```

### ⚫ XSS — `mystickyelements-admin.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1101 +1101 @@
+                                               // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][mobile]"
```

### ⚫ XSS — `mystickyelements-admin.php:1102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1102 +1102 @@
+                                               // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                data-social-channel-view="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1104 +1104 @@
+                                               // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                id="social_channel_<?php echo esc_attr($social_channel); ?>_mobile" <?php checked(@$social_channel_value['mobile'], '1'); ?> />&nbsp
```

### ⚫ XSS — `mystickyelements-admin.php:1118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1118 +1118 @@
+                                       // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                        name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][open_new_tab]"
```

### ⚫ XSS — `mystickyelements-admin.php:1120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1120 +1120 @@
+                                       // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                        id="social_channel_<?php echo esc_attr($social_channel); ?>_open_tab" <?php checked(@$social_channel_value['open_new_tab'], '1'); ?> />
```

### ⚫ XSS — `mystickyelements-admin.php:1128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1128 +1128 @@
+                                  // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                   data-slug="<?php echo esc_html($social_channel); ?>"><?php esc_html_e('Appearance Settings', 'mystickyelements'); ?>&nbsp<i
```

### ⚫ XSS — `mystickyelements-admin.php:1139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1139 +1139 @@
+                                            // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                             <input type="button" data-slug="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1144 +1144 @@
+                                            // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                             <div id="social-channel-<?php echo esc_attr($social_channel); ?>-icon"
```

### ⚫ XSS — `mystickyelements-admin.php:1147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1147 +1147 @@
+                                                     // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                      id="social-channel-<?php echo esc_attr($social_channel); ?>-custom-icon-img"
```

### ⚫ XSS — `mystickyelements-admin.php:1150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1150 +1150 @@
+                                                      // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                       data-slug="<?php echo esc_attr($social_channel); ?>">x</span>
```

### ⚫ XSS — `mystickyelements-admin.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1154 +1154 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    id="social-channel-<?php echo esc_attr($social_channel); ?>-custom-icon"
```

### ⚫ XSS — `mystickyelements-admin.php:1155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1155 +1155 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][custom_icon]"
```

### ⚫ XSS — `mystickyelements-admin.php:1160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1160 +1160 @@
+                                                           // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                            data-slug="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1161 +1161 @@
+                                                           // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                            name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][stretch_custom_icon]"
```

### ⚫ XSS — `mystickyelements-admin.php:1171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1171 +1171 @@
+                                            // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                             <select id="mystickyelements-<?php echo esc_attr($social_channel); ?>-custom-icon"
```

### ⚫ XSS — `mystickyelements-admin.php:1172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1172 +1172 @@
+                                                    // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                     data-slug="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1173 +1173 @@
+                                                    // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                     name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][fontawesome_icon]"
```

### ⚫ XSS — `mystickyelements-admin.php:1192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1192 +1192 @@
+                                                    // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                     name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][channel_type]"
```

### ⚫ XSS — `mystickyelements-admin.php:1193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1193 +1193 @@
+                                                    // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                     data-id="social-channel-<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1194 +1194 @@
+                                                    // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                     data-slug="social-<?php echo esc_attr($social_channel); ?>">
```

### ⚫ XSS — `mystickyelements-admin.php:1217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1217 +1217 @@
+											// FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" data-slug="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1218 +1218 @@
+												   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 												   id="social-<?php echo esc_attr($social_channel); ?>-bg_color"
```

### ⚫ XSS — `mystickyelements-admin.php:1219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1219 +1219 @@
+												   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 												   name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][bg_color]"
```

### ⚫ XSS — `mystickyelements-admin.php:1229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1229 +1229 @@
+													   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 													   data-soical-icon="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1230 +1230 @@
+													   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 													   id="social-<?php echo esc_attr($social_channel); ?>-icon_color"
```

### ⚫ XSS — `mystickyelements-admin.php:1231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1231 +1231 @@
+													   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 													   name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][icon_color]"
```

### ⚫ XSS — `mystickyelements-admin.php:1241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1241 +1241 @@
+												   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 												   data-soical-text-color="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1242 +1242 @@
+												   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 												   id="social-<?php echo esc_attr($social_channel); ?>-icon_text_color"
```

### ⚫ XSS — `mystickyelements-admin.php:1243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1243 +1243 @@
+												   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 												   name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][icon_text_color]"
```

### ⚫ XSS — `mystickyelements-admin.php:1252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1252 +1252 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    id="social-<?php echo esc_attr($social_channel); ?>-icon_text"
```

### ⚫ XSS — `mystickyelements-admin.php:1253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1253 +1253 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][icon_text]"
```

### ⚫ XSS — `mystickyelements-admin.php:1255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1255 +1255 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    data-icontext="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1264 +1264 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    id="social-<?php echo esc_attr($social_channel); ?>-icon_text_size"
```

### ⚫ XSS — `mystickyelements-admin.php:1265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1265 +1265 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][icon_text_size]"
```

### ⚫ XSS — `mystickyelements-admin.php:1267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1267 +1267 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    min="0" data-icontextsize="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1277 +1277 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][hover_text]"
```

### ⚫ XSS — `mystickyelements-admin.php:1279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1279 +1279 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    data-icontext="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1295 +1295 @@
+                                                   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                    name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][pre_set_message]"
```

### ⚫ XSS — `mystickyelements-admin.php:1316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1316 +1316 @@
+												   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 												   name="social-channels-tab[<?php echo esc_attr($social_channel); ?>][use_whatsapp_web]"
```

### ⚫ XSS — `mystickyelements-admin.php:1318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1318 +1318 @@
+												   // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
 												   id="social_channel_<?php echo esc_attr($social_channel); ?>_use_whatsapp_web" <?php checked($social_channel_value['use_whatsapp_web'], '1'); ?> />
```

### ⚫ XSS — `mystickyelements-admin.php:1327` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1327 +1327 @@
+                        // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                         <svg class="social-channel-close" data-slug="<?php echo esc_attr($social_channel); ?>"
```

### ⚫ XSS — `mystickyelements-admin.php:1335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1335 +1335 @@
+                                                     // FIX: esc_html( $social_channel )   /* or esc_attr / wp_kses_post depending on context */
                                                      data-slug="<?php echo esc_attr($social_channel); ?>"><?php esc_html_e('Remove channel', 'mystickyelements'); ?></a></span>
```

### ⚫ XSS — `mystickyelements-admin.php:1395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1395 +1395 @@
+						// FIX: esc_html( $count )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<div class="updated settings-error notice is-dismissible "><p><strong>' . esc_html__( $count . ' message deleted.','mystickyelements'). '</p></strong></div>';
```

### ⚫ XSS — `mystickyelements-admin.php:1453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements-admin.php
+++ b/mystickyelements-admin.php
@@ -1453 +1453 @@
+									// FIX: esc_html( $_GET['search-contact'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="search" id="post-search-input" name="search-contact" value="<?php echo esc_attr((isset($_GET['search-contact']) && $_GET['search-contact'] != '') ? esc_attr($_GET['search-contact']) : ''); ?>">
```

### ⚫ XSS — `mystickyelements.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -117 +117 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=general" class="nav-tab <?php echo esc_attr($active_tab == 'general' ? 'nav-tab-active' : ''); ?>">General Settings</a>
```

### ⚫ XSS — `mystickyelements.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -118 +118 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_1" class="nav-tab <?php echo esc_attr($active_tab == 'element_1' ? 'nav-tab-active' : ''); ?>">E1</a>
```

### ⚫ XSS — `mystickyelements.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -119 +119 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_2" class="nav-tab <?php echo esc_attr($active_tab == 'element_2' ? 'nav-tab-active' : ''); ?>">E2</a>
```

### ⚫ XSS — `mystickyelements.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -120 +120 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_3" class="nav-tab <?php echo esc_attr($active_tab == 'element_3' ? 'nav-tab-active' : ''); ?>">E3</a>
```

### ⚫ XSS — `mystickyelements.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -121 +121 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_4" class="nav-tab <?php echo esc_attr($active_tab == 'element_4' ? 'nav-tab-active' : ''); ?>">E4</a>
```

### ⚫ XSS — `mystickyelements.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -122 +122 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_5" class="nav-tab <?php echo esc_attr($active_tab == 'element_5' ? 'nav-tab-active' : ''); ?>">E5</a>
```

### ⚫ XSS — `mystickyelements.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -123 +123 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_6" class="nav-tab <?php echo esc_attr($active_tab == 'element_6' ? 'nav-tab-active' : ''); ?>">E6</a>
```

### ⚫ XSS — `mystickyelements.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -124 +124 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_7" class="nav-tab <?php echo esc_attr($active_tab == 'element_7' ? 'nav-tab-active' : ''); ?>">E7</a>
```

### ⚫ XSS — `mystickyelements.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -125 +125 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_8" class="nav-tab <?php echo esc_attr($active_tab == 'element_8' ? 'nav-tab-active' : ''); ?>">E8</a>
```

### ⚫ XSS — `mystickyelements.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -126 +126 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_9" class="nav-tab <?php echo esc_attr($active_tab == 'element_9' ? 'nav-tab-active' : ''); ?>">E9</a>
```

### ⚫ XSS — `mystickyelements.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickyelements.php
+++ b/mystickyelements.php
@@ -127 +127 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=my-sticky-elements-settings&tab=element_10" class="nav-tab <?php echo esc_attr($active_tab == 'element_10' ? 'nav-tab-active' : ''); ?>">E10</a>
```

---

```
======================================
Round Summary

Target:          mystickyelements
Version:         2.3.8
Finding:         broken_access_control via authed-ajax:sticky_element_update_status
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 65
Root Cause:      wp_ajax_sticky_element_update_status -> update_status()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
