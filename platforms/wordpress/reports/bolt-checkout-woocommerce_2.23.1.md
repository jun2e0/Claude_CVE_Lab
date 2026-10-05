# Vulnerability Scan Report — `bolt-checkout-woocommerce` v2.23.1

- Generated: 2026-10-05 22:34:48Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2472070b5b7325bdd6343ce7b603cea6ef754218dc27d7b957693c35890b1ade`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 7 |
| 🧭 sweep_review | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/classes/class-bolt-subscription.php:463` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-bolt-subscription.php
+++ b/includes/classes/class-bolt-subscription.php
@@ -463 +463 @@
+		// FIX: json_decode($plans_frequency_details) OR unserialize($plans_frequency_details, ['allowed_classes' => false])
 		$plans_frequency_details = maybe_unserialize( wc_clean( wp_unslash( $_POST['bolt-subscription-plans-details'] ) ) );
```

### 🔶 FILE_UPLOAD — `includes/classes/class-bolt-metrics-client.php:323` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in post_metrics (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/bolt-payment-gateway-helpers.php:147` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/bolt-payment-gateway-helpers.php:148` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/bolt-payment-gateway-helpers.php:584` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in set_cart_by_bolt_reference - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/bolt-payment-gateway-helpers.php:722` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in set_cart_by_bolt_reference_return_all_error - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/classes/class-bolt-page-checkout.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in set_user_id - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/functions/bolt-cart-functions.php:410` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in load_cart_from_native_wc_session - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\classes\class-bolt-auth-redirect.php:96` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST bolt /redirect -> auth_redirect`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST bolt /redirect reaches auth_redirect() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/bolt-payment-gateway-helpers.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/bolt-payment-gateway-helpers.php
+++ b/includes/bolt-payment-gateway-helpers.php
@@ -94 +94 @@
+		// FIX: use an allowlist; validate_file($get_data) and restrict to a known base dir
 		$get_data    = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/class-bolt-debug.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-bolt-debug.php
+++ b/includes/classes/class-bolt-debug.php
@@ -94 +94 @@
+			// FIX: use an allowlist; validate_file($get_data) and restrict to a known base dir
 			$get_data            = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/class-bolt-get-account.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-bolt-get-account.php
+++ b/includes/classes/class-bolt-get-account.php
@@ -104 +104 @@
+			// FIX: use an allowlist; validate_file($get_data) and restrict to a known base dir
 			$get_data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/class-bolt-order-creator.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-bolt-order-creator.php
+++ b/includes/classes/class-bolt-order-creator.php
@@ -112 +112 @@
+			// FIX: use an allowlist; validate_file($get_data) and restrict to a known base dir
 			$get_data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/class-bolt-shipping-and-tax.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-bolt-shipping-and-tax.php
+++ b/includes/classes/class-bolt-shipping-and-tax.php
@@ -98 +98 @@
+			// FIX: use an allowlist; validate_file($bolt_order_json) and restrict to a known base dir
 			$bolt_order_json = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/class-bolt-update-cart.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-bolt-update-cart.php
+++ b/includes/classes/class-bolt-update-cart.php
@@ -111 +111 @@
+			// FIX: use an allowlist; validate_file($get_data) and restrict to a known base dir
 			$get_data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/traits/trait-bolt-controller.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/traits/trait-bolt-controller.php
+++ b/includes/traits/trait-bolt-controller.php
@@ -72 +72 @@
+		// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 		$this->request_payload        = file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/Bugsnag/Request.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/Bugsnag/Request.php
+++ b/lib/Bugsnag/Request.php
@@ -40 +40 @@
+			// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 			$input = file_get_contents( 'php://input' );
```

### ⚫ PHP_OBJECT_INJECTION — `includes/functions/third-party/wc-conditional-shipping-and-payments.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('third-party'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=woocommerce_enable_shipping_calc, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bolt-checkout-woocommerce
Version:         2.23.1
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 9
Root Cause:      $plans_frequency_details = maybe_unserialize( wc_clean( wp_unslash( $_POST['bolt
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
