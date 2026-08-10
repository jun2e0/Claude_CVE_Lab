# Vulnerability Scan Report — `alpack` v1.3.12

- Generated: 2026-08-10 05:00:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e6a80857ed29e14e7cda675c1eeeec5dcb37e81cf7fdba683ad4a0bafd8214f7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 6 |
| 🟣 authz_review | 4 |
| 🔵 inconclusive_authgated | 11 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/api.php:236` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api.php
+++ b/includes/api.php
@@ -236 +236 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('presslearn_plugin_key', $key);
```

### 🔵 PLUGIN_INSTALL — `presslearn-plugin.php:623` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches activate_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/presslearn-plugin.php
+++ b/presslearn-plugin.php
@@ -623 +623 @@
+            // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
             $this->activate_plugin(sanitize_text_field(wp_unslash($_GET['presslearn_key'])));
```

### 🔵 FILE_UPLOAD — `presslearn-plugin.php:3454` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/presslearn-plugin.php
+++ b/presslearn-plugin.php
@@ -3454 +3454 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $movefile = wp_handle_upload($file, $upload_overrides);
```

### 🔵 LFI — `templates/admin-ads.php:95` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-ads.php
+++ b/templates/admin-ads.php
@@ -95 +95 @@
+                // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
                 $file_content = file_get_contents($file['tmp_name']);
```

### 🔵 LFI — `templates/admin-ads.php:124` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-ads.php
+++ b/templates/admin-ads.php
@@ -124 +124 @@
+                // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
                 $file_content = file_get_contents($file['tmp_name']);
```

### 🔵 OPTIONS_WRITE — `templates/admin-analytics.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-analytics.php
+++ b/templates/admin-analytics.php
@@ -88 +88 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('presslearn_analytics_use_cloudflare', $use_cloudflare);
```

### 🔵 OPTIONS_WRITE — `templates/admin-auto-index.php:50` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-auto-index.php
+++ b/templates/admin-auto-index.php
@@ -50 +50 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('presslearn_auto_indexing_enabled', $auto_indexing_enabled);
```

### 🔵 OPTIONS_WRITE — `templates/admin-click-protection.php:68` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-click-protection.php
+++ b/templates/admin-click-protection.php
@@ -68 +68 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('presslearn_click_protection_use_cloudflare', $use_cloudflare);
```

### 🔵 OPTIONS_WRITE — `templates/admin-header-footer.php:50` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-header-footer.php
+++ b/templates/admin-header-footer.php
@@ -50 +50 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('presslearn_header_code', $header);
```

### 🔵 OPTIONS_WRITE — `templates/admin-header-footer.php:55` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-header-footer.php
+++ b/templates/admin-header-footer.php
@@ -55 +55 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('presslearn_footer_code', $footer);
```

### 🔵 OPTIONS_WRITE — `templates/admin-header-footer.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-header-footer.php
+++ b/templates/admin-header-footer.php
@@ -60 +60 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('presslearn_body_open_code', $body_open);
```

### 🔵 OPTIONS_WRITE — `templates/admin-header-footer.php:65` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-header-footer.php
+++ b/templates/admin-header-footer.php
@@ -65 +65 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('presslearn_before_closing_body_code', $before_closing);
```

### 🟣 BROKEN_ACCESS_CONTROL — `presslearn-plugin.php:1274` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:presslearn_track_pageview`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler track_pageview() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['presslearn_tracking_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `presslearn-plugin.php:2857` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:presslearn_block_current_ip`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler presslearn_block_current_ip_ajax() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['presslearn_block_ip_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `presslearn-plugin.php:1273` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:presslearn_track_pageview`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax track_pageview() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `presslearn-plugin.php:2856` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:presslearn_block_current_ip`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax presslearn_block_current_ip_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `presslearn-plugin.php:4925` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=presslearn_header_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `presslearn-plugin.php:4940` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=presslearn_body_open_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `presslearn-plugin.php:4955` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=presslearn_before_closing_body_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `presslearn-plugin.php:4970` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=presslearn_footer_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-quick-button.php:133` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=presslearn_button_preset)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `presslearn-plugin.php:1278` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler track_pageview is [PUBLIC | HIGH] with guard=presslearn_tracking_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/admin-analytics.php:1124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin-analytics.php
+++ b/templates/admin-analytics.php
@@ -1124 +1124 @@
+                            // FIX: esc_html( $use_cloudflare )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="checkbox" name="use_cloudflare" <?php echo esc_attr($use_cloudflare === 'yes' ? 'checked' : ''); ?>>
```

### ⚫ XSS — `templates/admin-auto-index.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin-auto-index.php
+++ b/templates/admin-auto-index.php
@@ -175 +175 @@
+                            // FIX: esc_html( $auto_indexing_enabled )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="checkbox" name="auto_indexing_enabled" <?php echo esc_attr($auto_indexing_enabled === 'yes' ? 'checked' : ''); ?>>
```

### ⚫ XSS — `templates/admin-click-protection.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin-click-protection.php
+++ b/templates/admin-click-protection.php
@@ -182 +182 @@
+                            // FIX: esc_html( $use_cloudflare )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="checkbox" name="use_cloudflare" <?php echo esc_attr($use_cloudflare === 'yes' ? 'checked' : ''); ?>>
```

---

```
======================================
Round Summary

Target:          alpack
Version:         1.3.12
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 3
Root Cause:      update_option('presslearn_plugin_key', $key);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
