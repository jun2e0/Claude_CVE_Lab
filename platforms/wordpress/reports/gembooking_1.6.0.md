# Vulnerability Scan Report — `gembooking` v1.6.0

- Generated: 2026-09-18 00:28:48Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d998de6e08e5e091250b9ce9b449ee482cbfe008cf7dae13b4d0a832cfce1aad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 12 |
| 🧭 sweep_review | 2 |
| 🟢 likely_true_positive_dataflow | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/api/qr-controller.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/api/qr-controller.php
+++ b/includes/api/qr-controller.php
@@ -95 +95 @@
+// FIX: esc_html( $png )   /* or esc_attr / wp_kses_post depending on context */
 echo $png; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- binary PNG image stream, not HTML output.
```

### 🟢 OPTIONS_WRITE — `addons/email/admin/settings.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $form_data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/addons/email/admin/settings.php
+++ b/addons/email/admin/settings.php
@@ -114 +114 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(GEMBOOKING_EMAIL_SETTINGS_NAME, wp_json_encode( $settings_data ), false );
```

### 🟢 OPTIONS_WRITE — `includes/admin/settings.php:237` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $form_data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings.php
+++ b/includes/admin/settings.php
@@ -237 +237 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( GEMBOOKING_SETTINGS_NAME, wp_json_encode( $settings_data ) );
```

### 🟢 OPTIONS_WRITE — `includes/admin/settings.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $form_data)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings.php
+++ b/includes/admin/settings.php
@@ -242 +242 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return add_option( GEMBOOKING_SETTINGS_NAME, wp_json_encode( $settings_data ) );
```

### 🟢 PRIVILEGE_ESCALATION — `includes/api/customer-profile-controller.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/includes/api/customer-profile-controller.php
+++ b/includes/api/customer-profile-controller.php
@@ -80 +80 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 wp_update_user( $update );
```

### 🟢 HEADER_INJECTION — `includes/api/qr-controller.php:89` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/api/qr-controller.php
+++ b/includes/api/qr-controller.php
@@ -89 +89 @@
+// FIX: strip CR/LF and sanitize before header( $png )
 header( 'Content-Length: ' . strlen( $png ) );
```

### 🟢 OPTIONS_WRITE — `includes/customize.php:261` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $incoming)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/customize.php
+++ b/includes/customize.php
@@ -261 +261 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION_NAME, wp_json_encode( $clean ) );
```

### 🔶 PHP_OBJECT_INJECTION — `addons/booking-form/api/forms-controller.php:821` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `addons/webhook/api/webhooks-controller.php:190` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `addons/webhook/api/webhooks-controller.php:194` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=delivery_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `addons/webhook/api/webhooks-controller.php:198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=events, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `addons/webhook/api/webhooks-controller.php:203` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `addons/woocommerce/product-linker.php:286` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_regular_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `addons/woocommerce/product-linker.php:287` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/classes/host.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_phone, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/database/exception-model.php:451` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/database/exception-model.php:631` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/integrations/abstract-provider.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=access_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `addons/booking-form/api/forms-controller.php:553` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from REST-PARAM in sanitize_answers - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\integrations-controller.php:796` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::NAMESPACE_V1 /integrations/oauth/callbac -> oauth_callback`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::NAMESPACE_V1 /integrations/oauth/callbac reaches oauth_callback() with NO authorization guard, and that path touches resolve_callback_provider() -> get() -> to_array() -> credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\classes\recurring-handler.php:24` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->namespace / . $this->rest_base . /liste -> handle`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $this->namespace / . $this->rest_base . /liste reaches handle() with NO authorization guard, and that path touches get() -> to_array() -> credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/api/integrations-controller.php:991` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/api/integrations-controller.php
+++ b/includes/api/integrations-controller.php
@@ -991 +991 @@
+					// FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
 					<div style="font-weight:600;color:#991b1b;font-size:13px;"><?php echo esc_html( $error ); ?></div>
```

---

```
======================================
Round Summary

Target:          gembooking
Version:         1.6.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 1
Root Cause:      echo $png; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- b
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
