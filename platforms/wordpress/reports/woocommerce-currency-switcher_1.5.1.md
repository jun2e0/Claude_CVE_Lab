# Vulnerability Scan Report — `woocommerce-currency-switcher` v1.5.1

- Generated: 2026-09-01 05:38:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `622b1c6df0969fabcb7d07dea060685ed4320dd7b54de11870d658469b9e27a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 32 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 52 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `classes/Rates/ExchangeRateLimiter.php:59` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Rates/ExchangeRateLimiter.php
+++ b/classes/Rates/ExchangeRateLimiter.php
@@ -59 +59 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $this->floorKey, wc_clean( $_POST[ $this->floorKey ] ), false );
```

### 🟠 OPTIONS_WRITE — `classes/Rates/ExchangeRateLimiter.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Rates/ExchangeRateLimiter.php
+++ b/classes/Rates/ExchangeRateLimiter.php
@@ -62 +62 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $this->ceilingKey, wc_clean( $_POST[ $this->ceilingKey ] ), false );
```

### 🟢 OPTIONS_WRITE — `classes/woocs.php:2918` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -2918 +2918 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocs', $currencies );
```

### 🟢 OPTIONS_WRITE — `classes/woocs.php:2922` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -2922 +2922 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocs_customer_signs', $customer_symbols );
```

### 🔵 OPTIONS_WRITE — `classes/smart-designer.php:171` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/smart-designer.php
+++ b/classes/smart-designer.php
@@ -171 +171 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'woocs_sd_' . intval( $_REQUEST['id'] ), $data );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1533` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1533 +1533 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_drop_down_view', $this->escape( $_POST['woocs_drop_down_view'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1534` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1534 +1534 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_currencies_aggregator', $this->escape( $_POST['woocs_currencies_aggregator'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1535` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1535 +1535 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_aggregator_key', $this->escape( $_POST['woocs_aggregator_key'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1537` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1537 +1537 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_welcome_currency', $this->escape( $_POST['woocs_welcome_currency'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1539` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1539 +1539 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_is_multiple_allowed', (int) $_POST['woocs_is_multiple_allowed'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1540` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1540 +1540 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_is_geoip_manipulation', (int) $_POST['woocs_is_geoip_manipulation'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1541` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1541 +1541 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_collect_statistic', (int) $_POST['woocs_collect_statistic'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1542` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1542 +1542 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_show_top_button', (int) $_POST['woocs_show_top_button'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1543` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1543 +1543 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_is_fixed_user_role', (int) $_POST['woocs_is_fixed_user_role'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1545` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1545 +1545 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_activate_page_list', $this->escape( $_POST['woocs_activate_page_list'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1546` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1546 +1546 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_activate_page_list_reverse', (int) $_POST['woocs_activate_page_list_reverse'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1549` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1549 +1549 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'woocs_is_fixed_enabled', (int) $_POST['woocs_is_fixed_enabled'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1550` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1550 +1550 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'woocs_is_fixed_coupon', (int) $_POST['woocs_is_fixed_coupon'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1551` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1551 +1551 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'woocs_is_fixed_shipping', (int) $_POST['woocs_is_fixed_shipping'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1553` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1553 +1553 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_force_pay_bygeoip_rules', (int) $_POST['woocs_force_pay_bygeoip_rules'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1564` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1564 +1564 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_customer_signs', $this->escape( $_POST['woocs_customer_signs'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1565` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1565 +1565 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_customer_price_format', $this->escape( $_POST['woocs_customer_price_format'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1566` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1566 +1566 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_currencies_rate_auto_update', $this->escape( $_POST['woocs_currencies_rate_auto_update'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1567` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1567 +1567 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_rate_auto_update_email', (int) $_POST['woocs_rate_auto_update_email'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1568` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1568 +1568 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_payments_rule_enabled', (int) $_POST['woocs_payments_rule_enabled'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1570` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1570 +1570 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_disable_reset_currency_bots', (int) $_POST['woocs_disable_reset_currency_bots'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1571` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1571 +1571 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_schema_in_current_currency', (int) $_POST['woocs_schema_in_current_currency'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1573` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1573 +1573 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_show_flags', (int) $_POST['woocs_show_flags'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1574` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1574 +1574 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_special_ajax_mode', (int) $_POST['woocs_special_ajax_mode'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1575` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1575 +1575 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_show_money_signs', (int) $_POST['woocs_show_money_signs'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1577` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1577 +1577 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_storage', $this->escape( $_POST['woocs_storage'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1578` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1578 +1578 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_storage_server', $this->escape( $_POST['woocs_storage_server'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1579` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1579 +1579 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_storage_port', $this->escape( $_POST['woocs_storage_port'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1582` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1582 +1582 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'woocs_is_auto_switcher', (int) $_POST['woocs_is_auto_switcher'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1584` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1584 +1584 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_skin', $this->escape( $_POST['woocs_auto_switcher_skin'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1585` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1585 +1585 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_side', $this->escape( $_POST['woocs_auto_switcher_side'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1586` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1586 +1586 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_top_margin', $this->escape( $_POST['woocs_auto_switcher_top_margin'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1587` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1587 +1587 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_color', $this->escape( $_POST['woocs_auto_switcher_color'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1588` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1588 +1588 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_hover_color', $this->escape( $_POST['woocs_auto_switcher_hover_color'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1589` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1589 +1589 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_basic_field', $this->escape( $_POST['woocs_auto_switcher_basic_field'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1590` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1590 +1590 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_additional_field', $this->escape( $_POST['woocs_auto_switcher_additional_field'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1591` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1591 +1591 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_show_page', $this->escape( $_POST['woocs_auto_switcher_show_page'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1592` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1592 +1592 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_hide_page', $this->escape( $_POST['woocs_auto_switcher_hide_page'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1593` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1593 +1593 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_mobile_show', $this->escape( $_POST['woocs_auto_switcher_mobile_show'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1594` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1594 +1594 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'woocs_auto_switcher_roll_px', $this->escape( $_POST['woocs_auto_switcher_roll_px'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1617` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1617 +1617 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'woocs_payment_control', (int) $this->escape( $_POST['woocs_payment_control'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1639` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1639 +1639 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_hide_cents', (int) $_POST['woocs_hide_cents'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1640` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1640 +1640 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_hide_on_front', (int) $_POST['woocs_hide_on_front'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1641` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1641 +1641 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_rate_plus', (float) $_POST['woocs_rate_plus'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1642` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1642 +1642 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_price_info', (int) $_POST['woocs_price_info'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1643` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1643 +1643 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_no_cents', $this->escape( $_POST['woocs_no_cents'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1644` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1644 +1644 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_restrike_on_checkout_page', (int) $_POST['woocs_restrike_on_checkout_page'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1645` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1645 +1645 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_show_approximate_amount', (int) $_POST['woocs_show_approximate_amount'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1646` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1646 +1646 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_show_approximate_price', (int) $_POST['woocs_show_approximate_price'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1647` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1647 +1647 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_shop_is_cached', (int) $_POST['woocs_shop_is_cached'] );
```

### 🔵 OPTIONS_WRITE — `classes/woocs.php:1648` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -1648 +1648 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocs_shop_is_cached_preloader', (int) $_POST['woocs_shop_is_cached_preloader'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocs.php:410` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woocs_set_currency_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler woocs_set_currency_ajax() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/statistic.php:241` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/woocs.php:1455` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_special_ajax_mode)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/woocs.php:2224` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_regular_price)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/woocs.php:3069` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_order_currency)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:444` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_show_flags)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:454` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_special_ajax_mode)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:464` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_show_money_signs)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:475` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_price_info)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:486` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_rate_auto_update_email)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:497` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_restrike_on_checkout_page)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:508` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_payments_rule_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:519` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_show_approximate_amount)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:530` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_show_approximate_price)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:543` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_shop_is_cached)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:547` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_shop_is_cached)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:553` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_shop_is_cached_preloader)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:564` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_show_top_button)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:583` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_activate_page_list)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:636` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_is_fixed_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:658` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_force_pay_bygeoip_rules)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:668` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_is_fixed_coupon)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:678` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_is_fixed_shipping)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:687` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_is_fixed_user_role)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:698` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_is_geoip_manipulation)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:761` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_is_auto_switcher)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:764` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_is_auto_switcher)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:824` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_auto_switcher_top_margin)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:875` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_auto_switcher_basic_field)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:887` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_auto_switcher_additional_field)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:899` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_auto_switcher_show_page)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options.php:911` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_auto_switcher_hide_page)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/plugin_options_2.php:730` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocs_shop_is_cached)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `classes/storage.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/storage.php
+++ b/classes/storage.php
@@ -139 +139 @@
+				// FIX: strip CR/LF and sanitize before header( $key )
 				setcookie( $key, $value, time() + 1 * 24 * 3600 ); // 1 day
```

### ⚫ SQLI — `classes/reports.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/reports.php
+++ b/classes/reports.php
@@ -63 +63 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $tmp )   /* never interpolate raw */
 			$tmp    = $wpdb->get_results( $wpdb->prepare( 'SELECT ID FROM ' . $wpdb->posts . ' WHERE post_type=%s AND post_status IN("' . $order_status . '") AND post_date >= %s AND post_date < %s', 'shop_order', $start_date, $end_date ), ARRAY_N );
```

### ⚫ XSS — `classes/smart-designer.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/smart-designer.php
+++ b/classes/smart-designer.php
@@ -40 +40 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				die( json_encode( $this->get( intval( $_REQUEST['id'] ) ) ) );
```

### ⚫ XSS — `classes/woocs.php:5916` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -5916 +5916 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		<option data-key="<?php echo esc_attr( $key ); ?>" value='<?php echo json_encode( $countries ); ?>' ><?php echo esc_html( $title ); ?></option>
```

### ⚫ BROKEN_ACCESS_CONTROL — `classes/alert.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woocs_dismiss_alert_`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax woocs_dismiss_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `classes/rate_alert.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woocs_manage_alert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax manage_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `classes/rate_alert.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis nonce: handler manage_alert is [NO-GUARD | CRITICAL] with guard=wp_ajax_woocs_manage_alert and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-currency-switcher
Version:         1.5.1
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      89  FalsePositives(x-verified): 7
Root Cause:      update_option( $this->floorKey, wc_clean( $_POST[ $this->floorKey ] ), false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
