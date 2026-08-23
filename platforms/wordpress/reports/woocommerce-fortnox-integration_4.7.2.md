# Vulnerability Scan Report — `woocommerce-fortnox-integration` v4.7.2

- Generated: 2026-08-23 10:15:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e17352710888cab9a7ec87ec51e0fb1fe66af35a38be09d5fac0907fd0ed9338`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 10 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/templates/settings.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches short_echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/templates/settings.php
+++ b/inc/templates/settings.php
@@ -86 +86 @@
+					   // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 					   href="<?= $current_page . '&section=' . $section[ 'name' ] ?>"><?= $title ?></a> <?= count( $sections ) - 1 !== $index ? '|' : '' ?>
```

### 🟢 XSS — `inc/fortnox/class-wf-utils.php:332` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc/fortnox/class-wf-utils.php
+++ b/inc/fortnox/class-wf-utils.php
@@ -332 +332 @@
+// FIX: esc_html( $logger )   /* or esc_attr / wp_kses_post depending on context */
 $logger->debug( print_r( $log, true ), $context );
```

### 🔵 OPTIONS_WRITE — `inc/fortnox/class-wf-ajax.php:99` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/fortnox/class-wf-ajax.php
+++ b/inc/fortnox/class-wf-ajax.php
@@ -99 +99 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'fortnox_organization_number', $_REQUEST['key'] );
```

### 🔵 OPTIONS_WRITE — `inc/fortnox/class-wf-ajax.php:370` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/fortnox/class-wf-ajax.php
+++ b/inc/fortnox/class-wf-ajax.php
@@ -370 +370 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'fortnox_auth_code' , $_REQUEST[ 'key' ] );
```

### 🔶 XSS — `inc/templates/settings.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/admin_views/class-wf-general-settings-view.php:103` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=fortnox_connected_organization_number, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/api/class-wf-organisation-callback-controller.php:48` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:REST:__return_true
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=fortnox_access_token_oauth2, guard=REST:__return_true)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/api/class-wf-organisation-callback-controller.php:49` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:REST:__return_true
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=fortnox_refresh_token, guard=REST:__return_true)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/class-wf-migrate.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=fortnox_license_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/fortnox/api/class-wf-products.php:392` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_regular_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/fortnox/api/class-wf-products.php:395` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/wetail/class-wf-ng-fortnox-auth.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `inc/admin_views/class-wf-product-additional-fields.php:89` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in add_fortnox_sales_account_field - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `inc/api/class-wf-organisation-callback-controller.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REST-PARAM in set_access_token - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/fortnox/api/class-wf-request.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $path)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/fortnox/api/class-wf-request.php
+++ b/inc/fortnox/api/class-wf-request.php
@@ -41 +41 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( self::FORTNOX_API_URL . $path, array( 'headers' => self::get_headers(), 'timeout' => 10 ) );
```

### ⚫ SSRF — `inc/fortnox/api/class-wf-request.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $path/$payload)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/fortnox/api/class-wf-request.php
+++ b/inc/fortnox/api/class-wf-request.php
@@ -138 +138 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( self::FORTNOX_API_URL . $path, $args );
```

---

```
======================================
Round Summary

Target:          woocommerce-fortnox-integration
Version:         4.7.2
Finding:         xss via short_echo
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 2
Root Cause:      href="<?= $current_page . '&section=' . $section[ 'name' ] ?>"><?= $title ?></a>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
