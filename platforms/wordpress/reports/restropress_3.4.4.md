# Vulnerability Scan Report — `restropress` v3.4.4

- Generated: 2026-09-02 06:12:30Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce401af078309007c349d9dcc9c739c20d93b89073ccf2e3c8071a75fc0599e2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 38 |
| 🟣 authz_review | 4 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 17 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 24 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin/home/class-rpress-onboarding.php:1854` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $file)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/admin/home/class-rpress-onboarding.php
+++ b/includes/admin/home/class-rpress-onboarding.php
@@ -1854 +1854 @@
+			// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 			$handle = fopen( $file, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### 🟡 SQLI — `includes/class-rpress-ajax.php:1548` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-rpress-ajax.php
+++ b/includes/class-rpress-ajax.php
@@ -1548 +1548 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $wpdb->get_results( $prepared_statement );
```

### 🟡 SSRF — `includes/gateways/paypal-standard.php:1960` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/gateways/paypal-standard.php
+++ b/includes/gateways/paypal-standard.php
@@ -1960 +1960 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(rpress_get_paypal_redirect(), $remote_post_vars);
```

### 🟢 FILE_DELETE — `includes/admin/home/class-rpress-onboarding.php:376` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/admin/home/class-rpress-onboarding.php
+++ b/includes/admin/home/class-rpress-onboarding.php
@@ -376 +376 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $upload['file'] );
```

### 🟢 FILE_DELETE — `includes/admin/home/class-rpress-onboarding.php:682` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/admin/home/class-rpress-onboarding.php
+++ b/includes/admin/home/class-rpress-onboarding.php
@@ -682 +682 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $source['file'] );
```

### 🟢 LFI — `includes/admin/home/class-rpress-onboarding.php:1594` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $ext/$text/$upload)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/home/class-rpress-onboarding.php
+++ b/includes/admin/home/class-rpress-onboarding.php
@@ -1594 +1594 @@
+// FIX: use an allowlist; validate_file($bytes) and restrict to a known base dir
 $bytes = file_get_contents( $upload['file'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 LFI — `includes/admin/home/class-rpress-onboarding.php:1603` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $ext/$text/$upload)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/home/class-rpress-onboarding.php
+++ b/includes/admin/home/class-rpress-onboarding.php
@@ -1603 +1603 @@
+// FIX: use an allowlist; validate_file($bytes) and restrict to a known base dir
 $bytes = file_get_contents( $upload['file'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 LFI — `includes/admin/home/class-rpress-onboarding.php:1697` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $ext/$text/$upload)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/home/class-rpress-onboarding.php
+++ b/includes/admin/home/class-rpress-onboarding.php
@@ -1697 +1697 @@
+// FIX: use an allowlist; validate_file($bytes) and restrict to a known base dir
 $bytes = file_get_contents( $upload['file'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 LFI — `includes/admin/home/class-rpress-onboarding.php:1754` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $ext/$text/$upload)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/home/class-rpress-onboarding.php
+++ b/includes/admin/home/class-rpress-onboarding.php
@@ -1754 +1754 @@
+// FIX: use an allowlist; validate_file($bytes) and restrict to a known base dir
 $bytes = file_get_contents( $upload['file'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 LFI — `includes/admin/home/class-rpress-onboarding.php:2026` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $text)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/home/class-rpress-onboarding.php
+++ b/includes/admin/home/class-rpress-onboarding.php
@@ -2026 +2026 @@
+// FIX: use an allowlist; validate_file($currency) and restrict to a known base dir
 return 'You are parsing an uploaded file for RestroPress online ordering. FIRST decide whether the file actually is a restaurant food or drink menu (a list of dishes or drinks, usually with prices and/or sections). Return only valid JSON using this shape: {"is_menu":true,"document_type":"menu","document_note":"","categories":[{"name":"Category","items":[{"name":"Item","description":"","price":"0.00","variants":[{"name":"Small","price":"0.00"}],"modifiers":[{"name":"Choose sauce","type":"single","options":[{"name":"Hot","price":"0.00"}]}],"dietary":["veg"],"confidence":0.94,"warnings":[]}]}],"warnings":[]}. If the file is NOT a restaurant menu, set "is_menu" to false, set "document_type" to a short lowercase label for what it actually looks like (for example "receipt", "invoice", "flyer", "leaflet", "letter", "article", "photo", or "unknown document"), put a one-sentence explanation in "document_note", and return "categories":[]. Use currency ' . $currency . '. Preserve real categories. Treat sizes as variants. Treat toppings, add-ons, spice levels, and required choices as modifiers. ' . $desc_rule . 'If unsure, include a warning and lower confidence. Never invent prices. File content: ' . $text;
```

### 🟢 DESERIALIZE — `includes/admin/reporting/reports.php:510` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $include_taxes)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/reporting/reports.php
+++ b/includes/admin/reporting/reports.php
@@ -510 +510 @@
+// FIX: json_decode($estimated) OR unserialize($estimated, ['allowed_classes' => false])
 return maybe_unserialize( $estimated );
```

### 🟢 HEADER_INJECTION — `includes/class-rpress.php:394` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/class-rpress.php
+++ b/includes/class-rpress.php
@@ -394 +394 @@
+// FIX: strip CR/LF and sanitize before header( $cookie_service )
 setcookie('service_type', $cookie_service, time() + (86400 * 30), '/');
```

### 🟢 CONTENT_DELETE — `includes/payments/functions.php:1709` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_comment`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $comment_id/$payment_id)]: taint reaches wp_delete_comment

**Suggested fix (diff):**

```diff
--- a/includes/payments/functions.php
+++ b/includes/payments/functions.php
@@ -1709 +1709 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $ret = wp_delete_comment( $comment_id, true );
```

### 🟢 HEADER_INJECTION — `includes/rp-core-functions.php:1445` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/rp-core-functions.php
+++ b/includes/rp-core-functions.php
@@ -1445 +1445 @@
+// FIX: strip CR/LF and sanitize before header( $service_type )
 setcookie( 'service_type', $service_type, time() + ( 86400 * 30 ), '/' );
```

### 🟢 HEADER_INJECTION — `includes/rp-core-functions.php:1462` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/rp-core-functions.php
+++ b/includes/rp-core-functions.php
@@ -1462 +1462 @@
+// FIX: strip CR/LF and sanitize before header( $service_date_raw )
 setcookie( 'service_date_manual', $service_date_raw, time() + ( 86400 * 30 ), '/' );
```

### 🟢 HEADER_INJECTION — `includes/rp-core-functions.php:1468` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/rp-core-functions.php
+++ b/includes/rp-core-functions.php
@@ -1468 +1468 @@
+// FIX: strip CR/LF and sanitize before header( $service_date )
 setcookie( 'service_date', $service_date, time() + ( 86400 * 30 ), '/' );
```

### 🟢 HEADER_INJECTION — `includes/rp-core-functions.php:1474` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/rp-core-functions.php
+++ b/includes/rp-core-functions.php
@@ -1474 +1474 @@
+// FIX: strip CR/LF and sanitize before header( $service_display_date )
 setcookie( 'delivery_date', $service_display_date, time() + ( 86400 * 30 ), '/' );
```

### 🟢 HEADER_INJECTION — `includes/rp-core-functions.php:1511` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/rp-core-functions.php
+++ b/includes/rp-core-functions.php
@@ -1511 +1511 @@
+// FIX: strip CR/LF and sanitize before header( $service_time_raw )
 setcookie( 'service_time', $service_time_raw, time() + ( 86400 * 30 ), '/' );
```

### 🟢 HEADER_INJECTION — `includes/rp-core-functions.php:1584` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/rp-core-functions.php
+++ b/includes/rp-core-functions.php
@@ -1584 +1584 @@
+// FIX: strip CR/LF and sanitize before header( $service_time_raw )
 setcookie( 'service_time', $service_time_raw, time() + ( 86400 * 30 ), '/' );
```

### 🟢 HEADER_INJECTION — `includes/rp-core-functions.php:3053` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/rp-core-functions.php
+++ b/includes/rp-core-functions.php
@@ -3053 +3053 @@
+// FIX: strip CR/LF and sanitize before header( $raw )
 setcookie( 'service_date', $raw, time() + ( 86400 * 30 ), '/' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-rpress-category-sorting.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rp_update_category_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_category_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/process-purchase.php:239` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rpress_process_checkout`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. unauth-ajax handler rpress_process_purchase_form() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/process-purchase.php:311` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rpress_process_checkout_login`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rpress_process_purchase_login() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/process-purchase.php:238` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rpress_process_checkout`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax rpress_process_purchase_form() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/admin/upgrades/classes/class-file-fooditem-log-migration.php:69` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $payment_id reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/home/views/menu-importer-page.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=enable_food_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/home/views/onboarding.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=enable_food_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/class-rpress-frontend-scripts.php:1033` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=primary_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/class-rpress-frontend-scripts.php:1051` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=primary_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/grid/fooditems.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=old_ui_ux)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/list/fooditems.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=old_ui_ux)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/rpress-user-dashboard.php:301` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=user_default_address_index)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-rpress-category-sorting.php:270` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=tax_position, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/home/class-rpress-onboarding.php:1048` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=default_gateway, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/api/class-rpress-api.php:323` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=rpress_api_user_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-rpress-api.php:206` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=rpress_api_user_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/api/class-rpress-api.php:344` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/api/class-rpress-api.php:361` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-rpress-ajax.php:2072` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=first_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-rpress-ajax.php:2073` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=last_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-rpress-ajax.php:2074` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_rpress_phone, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/firebase/class-rpress-firebase-fcm-impl.php:66` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/install.php:468` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/install.php:473` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/payments/functions.php:1119` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=rpress_earnings_total, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/payments/functions.php:1121` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=rpress_earnings_total, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/privacy-functions.php:1118` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_rpress_log_ip, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/rp-actions.php:61` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=tax_rate, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/rp-core-functions.php:122` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/rp-core-functions.php:125` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `templates/rpress-user-dashboard.php:534` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_rpress_phone, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `templates/rpress-user-dashboard.php:620` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=first_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `templates/rpress-user-dashboard.php:621` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=last_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `templates/rpress-user-dashboard.php:622` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_rpress_phone, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/login-register.php:101` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in rpress_log_user_in - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/login-register.php:102` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in rpress_log_user_in - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/rest-api/Utilities/RP_JWT_Verifier.php:142` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in checking_user - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/rest-api/Utilities/RP_JWT_Verifier.php:143` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in checking_user - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-rpress-ajax.php:2015` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler delete_user_address is [PUBLIC | HIGH] with guard=rpress-user-address and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-rpress-ajax.php:2048` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler default_user_address is [PUBLIC | HIGH] with guard=rpress-user-address and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/admin/class-rp-addon-sorting.php:232` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_category_order is [ANY-LOGGED-IN? | HIGH] with guard=term_order_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-rpress-ajax.php:369` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_category is [ANY-LOGGED-IN? | HIGH] with guard=add-category and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_rpress_process_checkout_login -> rpress_process_purchase_login`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_rpress_process_checkout_login reaches rpress_process_purchase_login() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/gateways/libraries/paypal/ipnlistener.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/libraries/paypal/ipnlistener.php
+++ b/includes/gateways/libraries/paypal/ipnlistener.php
@@ -260 +260 @@
+                // FIX: use an allowlist; validate_file($encoded_data) and restrict to a known base dir
                 $encoded_data .= '&'.file_get_contents('php://input');
```

### ⚫ LFI — `includes/gateways/stripe.php:642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/stripe.php
+++ b/includes/gateways/stripe.php
@@ -642 +642 @@
+	// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 	$payload          = file_get_contents( 'php://input' );
```

### ⚫ DESERIALIZE — `includes/admin/fooditems/dashboard-columns.php:403` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fooditems/dashboard-columns.php
+++ b/includes/admin/fooditems/dashboard-columns.php
@@ -403 +403 @@
+// FIX: json_decode($new_id) OR unserialize($new_id, ['allowed_classes' => false])
 add_post_meta( $new_id, $meta_key, maybe_unserialize( $value ) );
```

### ⚫ SSRF — `includes/class-rpress-ajax.php:1811` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-rpress-ajax.php
+++ b/includes/class-rpress-ajax.php
@@ -1811 +1811 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.restropress.com', array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### ⚫ SSRF — `includes/class-rpress-ajax.php:1909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-rpress-ajax.php
+++ b/includes/class-rpress-ajax.php
@@ -1909 +1909 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.restropress.com', array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### ⚫ XSS — `includes/class-rpress-ajax.php:1928` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-rpress-ajax.php
+++ b/includes/class-rpress-ajax.php
@@ -1928 +1928 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $return );
```

### ⚫ FILE_UPLOAD — `includes/admin/import/import-functions.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/import-functions.php
+++ b/includes/admin/import/import-functions.php
@@ -55 +55 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	$import_file  = wp_handle_upload( $_FILES['rpress-import-file'], array( 'test_form' => false ) );
```

### ⚫ XSS — `includes/admin/customers/class-customer-table.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/customers/class-customer-table.php
+++ b/includes/admin/customers/class-customer-table.php
@@ -88 +88 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( $_REQUEST['orderby'] ) ) . '" />';
```

### ⚫ XSS — `includes/admin/customers/class-customer-table.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/customers/class-customer-table.php
+++ b/includes/admin/customers/class-customer-table.php
@@ -90 +90 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( $_REQUEST['order'] ) ) . '" />';
```

### ⚫ XSS — `includes/admin/customers/class-customer-table.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/customers/class-customer-table.php
+++ b/includes/admin/customers/class-customer-table.php
@@ -92 +92 @@
+			// FIX: esc_html( $_REQUEST['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="status" value="' . esc_attr( sanitize_text_field( $_REQUEST['status'] ) ) . '" />';
```

### ⚫ XSS — `includes/admin/discounts/class-discount-codes-table.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/discounts/class-discount-codes-table.php
+++ b/includes/admin/discounts/class-discount-codes-table.php
@@ -85 +85 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( $_REQUEST['orderby'] )  ) . '" />';
```

### ⚫ XSS — `includes/admin/discounts/class-discount-codes-table.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/discounts/class-discount-codes-table.php
+++ b/includes/admin/discounts/class-discount-codes-table.php
@@ -87 +87 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( $_REQUEST['order'] ) ) . '" />';
```

### ⚫ XSS — `includes/admin/discounts/edit-discount.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/discounts/edit-discount.php
+++ b/includes/admin/discounts/edit-discount.php
@@ -343 +343 @@
+		// FIX: esc_html( $_GET['discount'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="discount-id" value="<?php echo absint( $_GET['discount'] ); ?>"/>
```

### ⚫ XSS — `includes/admin/fooditems/dashboard-columns.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fooditems/dashboard-columns.php
+++ b/includes/admin/fooditems/dashboard-columns.php
@@ -216 +216 @@
+				// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="' . esc_attr( $term->slug ) . '"' . esc_attr($selected) . '>' . esc_html( $term->name ) .' (' . esc_html($term->count) .')</option>';
```

### ⚫ XSS — `includes/admin/fooditems/dashboard-columns.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fooditems/dashboard-columns.php
+++ b/includes/admin/fooditems/dashboard-columns.php
@@ -228 +228 @@
+				// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="' . esc_attr( $term->slug ) . '"' . esc_attr($selected) . '>' . esc_html( $term->name ) .' (' . esc_html($term->count) .')</option>';
```

### ⚫ XSS — `includes/admin/fooditems/dashboard-columns.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fooditems/dashboard-columns.php
+++ b/includes/admin/fooditems/dashboard-columns.php
@@ -240 +240 @@
+				// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="' . esc_attr( $term->slug ) . '"' . esc_attr($selected) . '>' . esc_html( $term->name ) .' (' . esc_html($term->count) .')</option>';
```

### ⚫ XSS — `includes/admin/payments/class-payments-table.php:1194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -1194 +1194 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( $_REQUEST['orderby'] ) ) . '" />';
```

### ⚫ XSS — `includes/admin/payments/class-payments-table.php:1196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -1196 +1196 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( $_REQUEST['order'] ) ). '" />';
```

### ⚫ XSS — `includes/admin/reporting/class-customer-reports-table.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reporting/class-customer-reports-table.php
+++ b/includes/admin/reporting/class-customer-reports-table.php
@@ -75 +75 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( $_REQUEST['orderby'] ) ). '" />';
```

### ⚫ XSS — `includes/admin/reporting/class-customer-reports-table.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reporting/class-customer-reports-table.php
+++ b/includes/admin/reporting/class-customer-reports-table.php
@@ -77 +77 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr(  sanitize_text_field( $_REQUEST['order'] ) ) . '" />';
```

### ⚫ XSS — `includes/admin/reporting/graphing.php:645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reporting/graphing.php
+++ b/includes/admin/reporting/graphing.php
@@ -645 +645 @@
+					// FIX: esc_html( $_GET['fooditem-id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="fooditem-id" value="<?php echo absint($_GET['fooditem-id']); ?>" />
```

### ⚫ XSS — `includes/admin/tools.php:1426` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools.php
+++ b/includes/admin/tools.php
@@ -1426 +1426 @@
+		// FIX: esc_html( $_REQUEST['rpress-debug-log-contents'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo esc_html(wp_strip_all_tags(sanitize_text_field(wp_unslash($_REQUEST['rpress-debug-log-contents']))));
```

### ⚫ XSS — `includes/admin/tools.php:1857` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools.php
+++ b/includes/admin/tools.php
@@ -1857 +1857 @@
+	// FIX: esc_html( $_POST['rpress-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_html(wp_strip_all_tags(sanitize_text_field(wp_unslash($_POST['rpress-sysinfo']))));
```

### ⚫ XSS — `templates/rpress-user-dashboard.php:539` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/rpress-user-dashboard.php
+++ b/templates/rpress-user-dashboard.php
@@ -539 +539 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<script>window.location.href = "' . esc_url($_SERVER['REQUEST_URI']) . '";</script>';
```

---

```
======================================
Round Summary

Target:          restropress
Version:         3.4.4
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      63  FalsePositives(x-verified): 24
Root Cause:      $handle = fopen( $file, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
