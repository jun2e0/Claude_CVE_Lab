# Vulnerability Scan Report — `subscription` v1.11.2

- Generated: 2026-08-31 08:51:04Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `33c9f6985543ef29f0d5ea4e8d582997249e5008465d0a9a7b77a5b2a1b302ad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 10 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/Admin/Menu.php:486` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menu.php
+++ b/includes/Admin/Menu.php
@@ -486 +486 @@
+// FIX: json_decode($new_id) OR unserialize($new_id, ['allowed_classes' => false])
 add_post_meta( $new_id, $key, maybe_unserialize( $value ) );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/Admin/views/subscription-gsc.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=none, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Illuminate/Gateways/Paypal/Paypal.php:734` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Illuminate/Gateways/Paypal/Paypal.php:962` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=plans, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Illuminate/Order.php:55` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_subscrpt_trial_ended, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Illuminate/Order.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_subscrpt_start_date, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Illuminate/Order.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_subscrpt_next_date, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Illuminate/RoleManagement.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wp_subscription_active_role, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Illuminate/RoleManagement.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wp_subscription_unactive_role, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/Ajax.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler install_woocommerce_plugin is [NO-GUARD | CRITICAL] with guard=wp_ajax_subscrpt_install_woocommerce_plugin and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/Ajax.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wps_subscription_activate_woocommerce_plugin is [NO-GUARD | CRITICAL] with guard=wp_ajax_subscrpt_activate_woocommerce_plugin and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/Illuminate/Gateways/Paypal/Paypal.php:482` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Illuminate/Gateways/Paypal/Paypal.php
+++ b/includes/Illuminate/Gateways/Paypal/Paypal.php
@@ -482 +482 @@
+		// FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
 		$raw_body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          subscription
Version:         1.11.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 1
Root Cause:      add_post_meta( $new_id, $key, maybe_unserialize( $value ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
