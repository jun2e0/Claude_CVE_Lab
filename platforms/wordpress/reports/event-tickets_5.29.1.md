# Vulnerability Scan Report — `event-tickets` v5.29.1

- Generated: 2026-07-30 01:22:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `716594419fbea0e1a3468b656273441586e6d02b01999b7c334a723bc0b71612`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 12 |

> Knowledge base has 14 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 RCE — `src/Tribe/Tickets.php:1866` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $post_id)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Tickets.php
+++ b/src/Tribe/Tickets.php
@@ -1866 +1866 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $tickets ) + allowlist
 $tickets = empty( $tickets ) ? [] : call_user_func_array( 'array_merge', $tickets );
```

### 🟢 RCE — `src/Tribe/Tickets.php:2469` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $post_id)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Tickets.php
+++ b/src/Tribe/Tickets.php
@@ -2469 +2469 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $tickets ) + allowlist
 return ! empty( $tickets ) ? call_user_func_array( 'array_merge', $tickets ) : [];
```

## Cross-verified false positives

### ⚫ RCE — `src/Tickets/Commerce/Gateways/Stripe/Webhooks/Handler.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Tickets/Commerce/Gateways/Stripe/Webhooks/Handler.php
+++ b/src/Tickets/Commerce/Gateways/Stripe/Webhooks/Handler.php
@@ -89 +89 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $event_handler ) + allowlist
 		return call_user_func_array( $event_handler, [ $event, $new_status, $request, $response ] );
```

### ⚫ LFI — `src/Tickets/Seating/Ajax_Methods.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Tickets/Seating/Ajax_Methods.php
+++ b/src/Tickets/Seating/Ajax_Methods.php
@@ -70 +70 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = trim( file_get_contents( 'php://input' ) );
```

### ⚫ OPEN_REDIRECT — `src/Tribe/Commerce/Cart.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Commerce/Cart.php
+++ b/src/Tribe/Commerce/Cart.php
@@ -124 +124 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $data['attendee_registration_url'], home_url() ) )
 				wp_redirect( $data['attendee_registration_url'] );
```

### ⚫ OPEN_REDIRECT — `src/Tribe/Commerce/Cart.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Commerce/Cart.php
+++ b/src/Tribe/Commerce/Cart.php
@@ -130 +130 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $data['checkout_url'], home_url() ) )
 				wp_redirect( $data['checkout_url'] );
```

### ⚫ OPEN_REDIRECT — `src/Tribe/Commerce/PayPal/Gateway.php:289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Commerce/PayPal/Gateway.php
+++ b/src/Tribe/Commerce/PayPal/Gateway.php
@@ -289 +289 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 		wp_redirect( $url );
```

### ⚫ XSS — `src/admin-views/list.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth, capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches echo, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/admin-views/list.php
+++ b/src/admin-views/list.php
@@ -79 +79 @@
+					// FIX: esc_html( $provider_obj )   /* or esc_attr / wp_kses_post depending on context */
 					echo $provider_obj->get_event_reports_link( $post_id );
```

### ⚫ HEADER_INJECTION — `src/Tribe/Commerce/PayPal/Gateway.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Commerce/PayPal/Gateway.php
+++ b/src/Tribe/Commerce/PayPal/Gateway.php
@@ -445 +445 @@
+		// FIX: strip CR/LF and sanitize before header( $invoice_cookie_name )
 		setcookie( self::$invoice_cookie_name, $invoice, time() + $this->invoice_expiration_time, COOKIEPATH, COOKIE_DOMAIN, $secure );
```

### ⚫ XSS — `common/src/views/promoter/auth.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/src/views/promoter/auth.php
+++ b/common/src/views/promoter/auth.php
@@ -41 +41 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( wp_login_url( $_SERVER['REQUEST_URI'] ) ); ?>">
```

### ⚫ XSS — `common/src/views/promoter/auth.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/src/views/promoter/auth.php
+++ b/common/src/views/promoter/auth.php
@@ -48 +48 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( wp_logout_url( $_SERVER['REQUEST_URI'] ) ); ?>">
```

### ⚫ XSS — `src/admin-views/tpp-orders.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/admin-views/tpp-orders.php
+++ b/src/admin-views/tpp-orders.php
@@ -206 +206 @@
+			   // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			   value="<?php echo esc_attr( isset( $_GET['page'] ) ? $_GET['page'] : '' ); ?>" />
```

### ⚫ BROKEN_ACCESS_CONTROL — `src/Tribe/Editor/Blocks/Rsvp.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:rsvp-process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler rsvp_process() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `common/src/Tribe/Ajax/Dropdown.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:tribe_dropdown`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler route() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tribe_dropdown'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          event-tickets
Version:         5.29.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 12
Root Cause:      $tickets = empty( $tickets ) ? [] : call_user_func_array( 'array_merge', $ticket
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
