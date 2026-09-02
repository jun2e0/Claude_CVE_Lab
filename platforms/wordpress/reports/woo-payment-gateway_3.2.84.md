# Vulnerability Scan Report — `woo-payment-gateway` v3.2.84

- Generated: 2026-09-02 07:18:39Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b9eb6782de32d084c1dc432d71a34d6de99f0af66da8ffba036c150f501886d3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 6 |
| 🧭 sweep_review | 5 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XXE — `includes/api/class-wc-braintree-controller-kount.php:93` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/includes/api/class-wc-braintree-controller-kount.php
+++ b/includes/api/class-wc-braintree-controller-kount.php
@@ -93 +93 @@
+			// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 			if ( @$document->loadXML( $xml ) ) {
```

### 🟠 OPTIONS_WRITE — `includes/api/class-wc-braintree-controller-settings.php:102` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api/class-wc-braintree-controller-settings.php
+++ b/includes/api/class-wc-braintree-controller-settings.php
@@ -102 +102 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $payment_method->get_option_key(), $settings );
```

### 🔶 XSS — `includes/admin/views/user-edit.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=method_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/views/user-edit.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=method_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/checkout/credit-card.php:12` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=icon_style)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/payment-methods.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=method_format)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-wc-braintree-update.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=braintree_wc_version, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/updates/update-3.2.32.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=button_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\class-wc-braintree-controller-3ds.php:33` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->rest_uri() vaulted_nonce -> get_vaulted_nonce`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->rest_uri() vaulted_nonce reaches get_vaulted_nonce() with NO authorization guard, and that path touches wc_braintree_connection_settings() -> wc_braintree_private_key() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\class-wc-braintree-controller-client-token.php:37` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->rest_uri() create -> get_client_token`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->rest_uri() create reaches get_client_token() with NO authorization guard, and that path touches generate_client_token() -> wc_braintree_connection_settings() -> wc_braintree_private_key() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\class-wc-braintree-controller-kount.php:83` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->rest_uri() (?P<api_key>[\w\_\-]+) -> process_event`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->rest_uri() (?P<api_key>[\w\_\-]+) reaches process_event() with NO authorization guard, and that path touches get_api_key() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\class-wc-braintree-controller-kount.php:83` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->deprecated_rest_uri() . kount (?P<api_k -> process_event`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->deprecated_rest_uri() . kount (?P<api_k reaches process_event() with NO authorization guard, and that path touches get_api_key() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\class-wc-braintree-controller-webhook.php:89` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->deprecated_rest_uri() webhooks/test -> get_sample_notification`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->deprecated_rest_uri() webhooks/test reaches get_sample_notification() with NO authorization guard, and that path touches gateway() -> wc_braintree_connection_settings() -> wc_braintree_private_key() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `includes/api/class-wc-braintree-controller-webhook.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/api/class-wc-braintree-controller-webhook.php
+++ b/includes/api/class-wc-braintree-controller-webhook.php
@@ -70 +70 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_row( $wpdb->prepare( "SELECT ID FROM $wpdb->posts WHERE ID = %d AND post_type = %s", $id, 'bfwc_subscription' ) );
```

### ⚫ SQLI — `includes/deprecated/api/class-wcs-braintree-controller.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/deprecated/api/class-wcs-braintree-controller.php
+++ b/includes/deprecated/api/class-wcs-braintree-controller.php
@@ -69 +69 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_row( $wpdb->prepare( "SELECT ID FROM $wpdb->posts WHERE ID = %d AND post_type = %s", $id, 'shop_subscription' ) );
```

---

```
======================================
Round Summary

Target:          woo-payment-gateway
Version:         3.2.84
Finding:         xxe via DOMDocument_load
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 2
Root Cause:      if ( @$document->loadXML( $xml ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
