# Vulnerability Scan Report — `chatbot` v8.5.8

- Generated: 2026-07-20 15:33:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `175848e9cb9c1625719f425875ec6094e0bf07831aa9aff780c2c8db655bd81c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 9 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 24 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/integration/grok/qcld-bot-grok.php:532` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/grok/qcld-bot-grok.php
+++ b/includes/integration/grok/qcld-bot-grok.php
@@ -532 +532 @@
+// FIX: wp_http_validate_url( $response_raw ) + host allowlist before the request
 $response_raw = wp_remote_post(
```

### 🟡 SSRF — `includes/integration/openai/plugin-upgrader/admin/license-settings-page.php:32` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/openai/plugin-upgrader/admin/license-settings-page.php
+++ b/includes/integration/openai/plugin-upgrader/admin/license-settings-page.php
@@ -32 +32 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get(
```

### 🟡 SSRF — `includes/integration/openai/plugin-upgrader/admin/license-settings-page.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/openai/plugin-upgrader/admin/license-settings-page.php
+++ b/includes/integration/openai/plugin-upgrader/admin/license-settings-page.php
@@ -56 +56 @@
+// FIX: wp_http_validate_url( $track_domain_request ) + host allowlist before the request
 $track_domain_request = wp_remote_get(openaiaddon_LICENSING_PRODUCT_DEV_URL."wp-json/qc-domain-tracker/v1/insertdomain/?license_key=".$license_key."&plugin_name=".$plugin_name."&current_domain=".$current_domain."&plugin_max_domain=".$plugin_max_domain."&buy_from=".$buy_from.'&server_type='.$server_type);
```

### 🟡 SSRF — `includes/integration/openai/plugin-upgrader/admin/license-settings-page.php:96` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/openai/plugin-upgrader/admin/license-settings-page.php
+++ b/includes/integration/openai/plugin-upgrader/admin/license-settings-page.php
@@ -96 +96 @@
+// FIX: wp_http_validate_url( $verify_purchase_code ) + host allowlist before the request
 $verify_purchase_code = wp_remote_get(wplivechat_LICENSING_PRODUCT_DEV_URL."wp-json/qc-envato/v1/checklicense/?license_key=".$purchase_code);
```

### 🟡 SSRF — `includes/integration/openai/plugin-upgrader/admin/license-settings-page.php:104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/openai/plugin-upgrader/admin/license-settings-page.php
+++ b/includes/integration/openai/plugin-upgrader/admin/license-settings-page.php
@@ -104 +104 @@
+// FIX: wp_http_validate_url( $track_domain_request ) + host allowlist before the request
 $track_domain_request = wp_remote_get(wplivechat_LICENSING_PRODUCT_DEV_URL."wp-json/qc-domain-tracker/v1/insertdomain/?license_key=".$purchase_code."&plugin_name=".$plugin_name."&current_domain=".$current_domain."&plugin_max_domain=1&buy_from=".$buy_from.'&server_type='.$server_type);
```

### 🟡 SSRF — `includes/openai/plugin-upgrader/admin/license-settings-page.php:32` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/openai/plugin-upgrader/admin/license-settings-page.php
+++ b/includes/openai/plugin-upgrader/admin/license-settings-page.php
@@ -32 +32 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get(
```

### 🟡 SSRF — `includes/openai/plugin-upgrader/admin/license-settings-page.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/openai/plugin-upgrader/admin/license-settings-page.php
+++ b/includes/openai/plugin-upgrader/admin/license-settings-page.php
@@ -56 +56 @@
+// FIX: wp_http_validate_url( $track_domain_request ) + host allowlist before the request
 $track_domain_request = wp_remote_get(openaiaddon_LICENSING_PRODUCT_DEV_URL."wp-json/qc-domain-tracker/v1/insertdomain/?license_key=".$license_key."&plugin_name=".$plugin_name."&current_domain=".$current_domain."&plugin_max_domain=".$plugin_max_domain."&buy_from=".$buy_from.'&server_type='.$server_type);
```

### 🟡 SSRF — `includes/openai/plugin-upgrader/admin/license-settings-page.php:96` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/openai/plugin-upgrader/admin/license-settings-page.php
+++ b/includes/openai/plugin-upgrader/admin/license-settings-page.php
@@ -96 +96 @@
+// FIX: wp_http_validate_url( $verify_purchase_code ) + host allowlist before the request
 $verify_purchase_code = wp_remote_get(wplivechat_LICENSING_PRODUCT_DEV_URL."wp-json/qc-envato/v1/checklicense/?license_key=".$purchase_code);
```

### 🟡 SSRF — `includes/openai/plugin-upgrader/admin/license-settings-page.php:104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/openai/plugin-upgrader/admin/license-settings-page.php
+++ b/includes/openai/plugin-upgrader/admin/license-settings-page.php
@@ -104 +104 @@
+// FIX: wp_http_validate_url( $track_domain_request ) + host allowlist before the request
 $track_domain_request = wp_remote_get(wplivechat_LICENSING_PRODUCT_DEV_URL."wp-json/qc-domain-tracker/v1/insertdomain/?license_key=".$purchase_code."&plugin_name=".$plugin_name."&current_domain=".$current_domain."&plugin_max_domain=1&buy_from=".$buy_from.'&server_type='.$server_type);
```

### 🟢 HEADER_INJECTION — `includes/openai/qcld-bot-openai.php:547` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/openai/qcld-bot-openai.php
+++ b/includes/openai/qcld-bot-openai.php
@@ -547 +547 @@
+// FIX: strip CR/LF and sanitize before header( $threads_id )
 setcookie( 'qcld_threads_id', $threads_id, time() + 60000, "/" );
```

### 🔵 HEADER_INJECTION — `includes/openai/qcld-bot-openai.php:517` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches setcookie, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/openai/qcld-bot-openai.php
+++ b/includes/openai/qcld-bot-openai.php
@@ -517 +517 @@
+                            // FIX: strip CR/LF and sanitize before header( $lasfivecookie )
                             setcookie('last_five_prompt', $lasfivecookie, time() + (60000), "/");
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-plugin-deactivate-feedback.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qcld_goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax qcld_goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:340` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_keyword`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler qcld_wb_chatbot_keyword() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['qcsecretbotnonceval123qc', 'wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:478` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_category_products`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler qcld_wb_chatbot_category_products() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:560` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_featured_products`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler qcld_wb_chatbot_featured_products() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:630` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_sale_products`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler qcld_wb_chatbot_sale_products() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:717` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_load_more`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler qcld_wb_chatbot_load_more() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:1223` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_recently_viewed_products`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler qcld_wb_chatbot_recently_viewed_products() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:1367` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_show_cart`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler qcld_wb_chatbot_show_cart() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:1424` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_only_cart`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler qcld_wb_chatbot_only_cart() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:1756` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_session_count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler qcld_wb_chatbot_session_count() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:1755` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qcld_wb_chatbot_session_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax qcld_wb_chatbot_session_count() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `qcld-wpwbot-search.php:310` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpbo_search_site`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpbo_search_site() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['qcsecretbotnonceval123qc', 'wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `qcld-wpwbot-search.php:633` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpbo_search_site_pagination`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpbo_search_site_pagination() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['qcsecretbotnonceval123qc', 'wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-common-function.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpbot_save_feedback`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpbot_save_feedback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-common-function.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpbot_save_report`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpbot_save_report() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-common-function.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_relevant_pages`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'get_relevant_pages' -> qcld_get_relevant_pages_ajax() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-common-function.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbot_save_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpbot_save_feedback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-common-function.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbot_save_report`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpbot_save_report() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/chat-sessions/wpbot-chat-sessions.php:684` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_wb_chatbot_conversation_save`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. unauth-ajax handler qcld_wb_chatbot_conversation_save() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['qcsecretbotnonceval123qc'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/chat-sessions/wpbot-chat-sessions.php:683` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qcld_wb_chatbot_conversation_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax qcld_wb_chatbot_conversation_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/openai/qcld-bot-openai.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:openai_settings_option`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax openai_settings_option_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/integration/gemini/qcld-bot-gemini.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_gemini_response`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler qcld_gemini_response_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/integration/openai/qcld-bot-openai.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_openai_response`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler qcld_openai_response_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/integration/openrouter/qcld-bot-openrouter.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:openrouter_response`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler openrouter_response_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_chatbot'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-qcld-bot-rag.php:869` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-qcld-bot-rag.php
+++ b/includes/class-qcld-bot-rag.php
@@ -869 +869 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $deleted )   /* never interpolate raw */
 $deleted = $wpdb->query("DELETE FROM $table_name WHERE id IN ($ids_string)"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### ⚫ SSRF — `includes/integration/gemini/qcld-bot-gemini.php:467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/gemini/qcld-bot-gemini.php
+++ b/includes/integration/gemini/qcld-bot-gemini.php
@@ -467 +467 @@
+// FIX: wp_http_validate_url( $response_raw ) + host allowlist before the request
 $response_raw = wp_remote_get( $url, array( 'timeout' => 30 ) );
```

### ⚫ SSRF — `includes/integration/grok/qcld-bot-grok.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/grok/qcld-bot-grok.php
+++ b/includes/integration/grok/qcld-bot-grok.php
@@ -232 +232 @@
+// FIX: wp_http_validate_url( $response_mess ) + host allowlist before the request
 $response_mess = wp_remote_post('https://api.x.ai/v1/chat/completions', [
```

### ⚫ SSRF — `includes/integration/grok/qcld-bot-grok.php:515` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/grok/qcld-bot-grok.php
+++ b/includes/integration/grok/qcld-bot-grok.php
@@ -515 +515 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### ⚫ SSRF — `includes/integration/openai/qcld-bot-openai.php:1179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/integration/openai/qcld-bot-openai.php
+++ b/includes/integration/openai/qcld-bot-openai.php
@@ -1179 +1179 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, $args);
```

### ⚫ XSS — `includes/admin/templates/rag.php:471` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/templates/rag.php
+++ b/includes/admin/templates/rag.php
@@ -471 +471 @@
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ?? '' ) ) ); // phpcs:ignore WordPress.Security.NonceVerification ?>">
```

### ⚫ XSS — `includes/admin/templates/rag.php:473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/templates/rag.php
+++ b/includes/admin/templates/rag.php
@@ -473 +473 @@
+                        // FIX: esc_html( $_GET['post_type'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="post_type" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['post_type'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification ?>">
```

### ⚫ XSS — `includes/admin/templates/rag.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/templates/rag.php
+++ b/includes/admin/templates/rag.php
@@ -476 +476 @@
+                        // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="search" id="rag-search-input" name="s" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['s'] ?? '' ) ) ); // phpcs:ignore WordPress.Security.NonceVerification ?>" placeholder="Search documents...">
```

### ⚫ XSS — `templates/app-templates/app-order-thankyou.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/app-templates/app-order-thankyou.php
+++ b/templates/app-templates/app-order-thankyou.php
@@ -20 +20 @@
+                    // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="<?php echo esc_url($order->get_checkout_payment_url()); ?>"
```

### ⚫ XSS — `templates/app-templates/app-order-thankyou.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/app-templates/app-order-thankyou.php
+++ b/templates/app-templates/app-order-thankyou.php
@@ -29 +29 @@
+                // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                 <p class="wpcommerce-notice wpcommerce-notice--success wpcommerce-thankyou-order-received"><?php echo wp_kses_post( apply_filters('wpcommerce_thankyou_order_received_text', esc_html__('Thank you. Your order has been received.', 'chatbot'), $order) ); ?></p>
```

### ⚫ XSS — `templates/app-templates/app-order-thankyou.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/app-templates/app-order-thankyou.php
+++ b/templates/app-templates/app-order-thankyou.php
@@ -33 +33 @@
+                        // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                         <strong><?php echo esc_html( $order->get_order_number() ); ?></strong>
```

### ⚫ XSS — `templates/app-templates/app-order-thankyou.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/app-templates/app-order-thankyou.php
+++ b/templates/app-templates/app-order-thankyou.php
@@ -37 +37 @@
+                        // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                         <strong><?php echo esc_html( wc_format_datetime($order->get_date_created()) ); ?></strong>
```

### ⚫ XSS — `templates/app-templates/app-order-thankyou.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/app-templates/app-order-thankyou.php
+++ b/templates/app-templates/app-order-thankyou.php
@@ -41 +41 @@
+                        // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                         <strong><?php echo esc_html( $order->get_formatted_order_total() ); ?></strong>
```

### ⚫ XSS — `templates/app-templates/app-order-thankyou.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/app-templates/app-order-thankyou.php
+++ b/templates/app-templates/app-order-thankyou.php
@@ -46 +46 @@
+                            // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                             <strong><?php echo wp_kses_post($order->get_payment_method_title()); ?></strong>
```

---

```
======================================
Round Summary

Target:          chatbot
Version:         8.5.8
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      35  FalsePositives(x-verified): 14
Root Cause:      $response_raw = wp_remote_post(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
