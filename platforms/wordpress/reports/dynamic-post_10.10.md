# Vulnerability Scan Report — `dynamic-post` v10.10

- Generated: 2026-09-12 05:37:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `acaa9fcb16f9b453ffb3d7754586022649b67bea56baa22342f7c1e8f4b8ade5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🧭 sweep_review | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 34 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13546` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13546 +13546 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('grok_monthly_recurring_topic', $recurring_topic);
```

### 🟢 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13559` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13559 +13559 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('grok_monthly_recurring_post_status', $recurring_status);
```

### 🟢 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13572` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13572 +13572 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('grok_max_link_age', $max_age);
```

### 🟢 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13581` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13581 +13581 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('grok_seo_keywords', $seo_keywords);
```

### 🔵 OPTIONS_WRITE — `dp-client-report.php:1541` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/dp-client-report.php
+++ b/dp-client-report.php
@@ -1541 +1541 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'dp_client_report_enabled', $enabled, false );
```

### 🔵 OPTIONS_WRITE — `dp-memory-scan.php:214` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/dp-memory-scan.php
+++ b/dp-memory-scan.php
@@ -214 +214 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             if ( isset( $_GET['activate-multi'] ) ) { delete_option( 'dp_first_run' ); return; } // don't hijack bulk activation
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13525` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13525 +13525 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('grok_include_sources', $include_sources);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13531` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13531 +13531 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('grok_monthly_recurring_enabled', $recurring_enabled);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13587` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13587 +13587 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('grok_autoadd_lm', $autoadd_lm);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13612` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13612 +13612 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('grok_monthly_recurring_verify', $monthly_verify);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13722` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13722 +13722 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_linkmaster_enabled', $enabled);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:13744` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -13744 +13744 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_linkmaster_open_new_tab', $new_tab);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:15458` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -15458 +15458 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_faq_scan_all_posts', $all_posts);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:15459` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -15459 +15459 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_faq_scan_pages', $pages);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16763` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16763 +16763 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_enabled', $enabled);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16843` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16843 +16843 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_grok_perpage', $grok_perpage);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16859` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16859 +16859 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_cornerstone', $aos_cornerstone);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16877` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16877 +16877 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_menu_enabled', $menu_enabled);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16905` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16905 +16905 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_menu_cleanup_on_delete', $menu_cleanup);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16912` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16912 +16912 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_autolist_children', $autolist);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16919` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16919 +16919 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_outbound_enabled', $outbound);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16927` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16927 +16927 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_name',    isset($_POST['dp_aos_biz_name'])    ? sanitize_text_field((string) $_POST['dp_aos_biz_name'])    : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16928` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16928 +16928 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_street',  isset($_POST['dp_aos_biz_street'])  ? sanitize_text_field((string) $_POST['dp_aos_biz_street'])  : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16929` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16929 +16929 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_city',    isset($_POST['dp_aos_biz_city'])    ? sanitize_text_field((string) $_POST['dp_aos_biz_city'])    : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16930` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16930 +16930 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_region',  isset($_POST['dp_aos_biz_region'])  ? sanitize_text_field((string) $_POST['dp_aos_biz_region'])  : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16931` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16931 +16931 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_postal',  isset($_POST['dp_aos_biz_postal'])  ? sanitize_text_field((string) $_POST['dp_aos_biz_postal'])  : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16932` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16932 +16932 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_country', isset($_POST['dp_aos_biz_country']) ? sanitize_text_field((string) $_POST['dp_aos_biz_country']) : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16933` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16933 +16933 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_phone',   isset($_POST['dp_aos_biz_phone'])   ? sanitize_text_field((string) $_POST['dp_aos_biz_phone'])   : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16937` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16937 +16937 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_type', $dp_biz_type_in);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16941` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16941 +16941 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_cid', isset($_POST['dp_aos_biz_cid']) ? sanitize_text_field((string) $_POST['dp_aos_biz_cid']) : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16945` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16945 +16945 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_logo',      isset($_POST['dp_aos_biz_logo'])      ? esc_url_raw((string) $_POST['dp_aos_biz_logo'])             : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16946` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16946 +16946 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_desc',      isset($_POST['dp_aos_biz_desc'])      ? sanitize_textarea_field((string) $_POST['dp_aos_biz_desc']) : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16947` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16947 +16947 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_founded',   isset($_POST['dp_aos_biz_founded'])   ? sanitize_text_field((string) $_POST['dp_aos_biz_founded'])  : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16948` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16948 +16948 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_employees', isset($_POST['dp_aos_biz_employees']) ? sanitize_text_field((string) $_POST['dp_aos_biz_employees']) : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16949` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16949 +16949 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_hours',     isset($_POST['dp_aos_biz_hours'])     ? sanitize_textarea_field((string) $_POST['dp_aos_biz_hours']) : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:16950` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -16950 +16950 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_biz_social',    isset($_POST['dp_aos_biz_social'])    ? sanitize_textarea_field((string) $_POST['dp_aos_biz_social']) : '');
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:17094` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -17094 +17094 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_aos_autoadd_linkmaster', $autoadd_lm);
```

### 🔵 OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:21649` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -21649 +21649 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_review_digest', $digest, false);
```

### 🔶 XSS — `wp_plugin_dynamic_post.php:645` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=content_css)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `post-types/post_type_dynamic_post.php:6048` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler refresh_dynamic_post_counts is [NO-GUARD | HIGH+SENSITIVE] with guard=wp_ajax_refresh_dynamic_post_counts and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `post-types/post_type_dynamic_post.php:22310` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dp_pageload_pull_handler is [NO-GUARD | HIGH] with guard=wp_ajax_dp_pageload_pull,wp_ajax_nopriv_dp_pageload_pull and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `post-types\post_type_dynamic_post.php:6048` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_refresh_dynamic_post_counts -> refresh_dynamic_post_counts`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_refresh_dynamic_post_counts reaches refresh_dynamic_post_counts() with NO authorization guard, and that path touches update_category_counts() -> return_result() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `post-types\post_type_dynamic_post.php:22310` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_dp_pageload_pull -> dp_pageload_pull_handler`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_dp_pageload_pull reaches dp_pageload_pull_handler() with NO authorization guard, and that path touches daily_auto_post() -> insert_dynamic_posts() -> return_result() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `post-types\post_type_dynamic_post.php:22310` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_dp_pageload_pull -> dp_pageload_pull_handler`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_nopriv_dp_pageload_pull reaches dp_pageload_pull_handler() with NO authorization guard, and that path touches daily_auto_post() -> insert_dynamic_posts() -> return_result() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `post-types/post_type_dynamic_post.php:6557` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -6557 +6557 @@
+// FIX: esc_html( $is_reviewer )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="dp_is_reviewer" id="dp_is_reviewer" value="1" <?php checked($is_reviewer); ?> <?php echo $can_set_flag ? '' : 'disabled'; ?>>
```

### ⚫ XSS — `post-types/post_type_dynamic_post.php:6657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -6657 +6657 @@
+// FIX: esc_html( $dp_is_comp_reviewer )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="dp_is_compliance_reviewer" id="dp_is_compliance_reviewer" value="1" <?php checked($dp_is_comp_reviewer); ?> <?php echo $can_set_flag ? '' : 'disabled'; ?>>
```

### ⚫ XSS — `post-types/post_type_dynamic_post.php:6669` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -6669 +6669 @@
+// FIX: esc_html( $dp_is_principal )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="dp_compliance_principal" id="dp_compliance_principal" value="1" <?php checked($dp_is_principal); ?> <?php echo $can_set_flag ? '' : 'disabled'; ?>>
```

### ⚫ XSS — `post-types/post_type_dynamic_post.php:7064` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -7064 +7064 @@
+                // FIX: esc_html( $reviewed )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="checkbox" name="dp_reviewed" value="1" <?php checked($reviewed && !$review_stale); ?> <?php echo $dp_can_approve ? '' : 'disabled'; ?>>
```

### ⚫ OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:7833` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -7833 +7833 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_wp_reviewed_enabled', $reviewed);
```

### ⚫ OPTIONS_WRITE — `post-types/post_type_dynamic_post.php:7834` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -7834 +7834 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('dp_wp_compliance_enabled', $compliance);
```

### ⚫ XSS — `post-types/post_type_dynamic_post.php:3335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -3335 +3335 @@
+            // FIX: esc_html( $progress )   /* or esc_attr / wp_kses_post depending on context */
             echo nl2br(esc_html($progress));
```

### ⚫ XSS — `post-types/post_type_dynamic_post.php:4230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/post-types/post_type_dynamic_post.php
+++ b/post-types/post_type_dynamic_post.php
@@ -4230 +4230 @@
+            // FIX: esc_html( $progress )   /* or esc_attr / wp_kses_post depending on context */
             echo nl2br(esc_html($progress));
```

### ⚫ BROKEN_ACCESS_CONTROL — `post-types/post_type_dynamic_post.php:9237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis nonce: handler dp_peer_intercept_link is [PUBLIC | HIGH+SENSITIVE] with guard=dp_peer_form_ and no capability check

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `post-types/post_type_dynamic_post.php:9039` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis nonce: handler dp_peer_intercept_manage is [PUBLIC | MED+SENSITIVE] with guard=dp_peer_manage_ and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dynamic-post
Version:         10.10
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      44  FalsePositives(x-verified): 10
Root Cause:      update_option('grok_monthly_recurring_topic', $recurring_topic);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
