# Vulnerability Scan Report — `storegrowth-sales-booster` v2.1.1

- Generated: 2026-07-25 05:24:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `483a8451c0abfe1fc25f6fab237e74669daf11256cca965984c48a59824fa970`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 12 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `modules/floating-notification-bar/includes/Ajax.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/modules/floating-notification-bar/includes/Ajax.php
+++ b/modules/floating-notification-bar/includes/Ajax.php
@@ -51 +51 @@
+// FIX: json_decode($input) OR unserialize($input, ['allowed_classes' => false])
 wp_send_json_success( maybe_unserialize( get_option( 'spsg_floating_notification_bar_settings' ) ) );
```

### 🟢 DESERIALIZE — `modules/progressive-discount-banner/includes/Ajax.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/modules/progressive-discount-banner/includes/Ajax.php
+++ b/modules/progressive-discount-banner/includes/Ajax.php
@@ -51 +51 @@
+// FIX: json_decode($input) OR unserialize($input, ['allowed_classes' => false])
 wp_send_json_success( maybe_unserialize( get_option( 'spsg_progressive_discount_banner_settings' ) ) );
```

### 🔵 RCE — `modules/fly-cart/includes/Ajax.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/modules/fly-cart/includes/Ajax.php
+++ b/modules/fly-cart/includes/Ajax.php
@@ -88 +88 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 					'htmlResponse'      => call_user_func( array( $this, $method ), $data ),
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_process_user_concent_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax spsg_process_user_concent_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_inisetup_flag_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax spsg_inisetup_flag_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/stock-bar/includes/Ajax.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_stock_bar_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/quick-view/includes/Ajax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:spsgqcv_quickview`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_quickview_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spsgqcv-security'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/quick-view/includes/Ajax.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_quick_view_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/progressive-discount-banner/includes/Ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_pd_banner_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/fly-cart/includes/Ajax.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_fly_cart_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/floating-notification-bar/includes/Ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_floating_notification_bar_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/direct-checkout/includes/Ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_direct_checkout_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/countdown-timer/includes/Ajax.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_countdown_timer_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/bogo/includes/Ajax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_bogo_general_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `integrations/includes/Dokan/Ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsg_bogo_vendors_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          storegrowth-sales-booster
Version:         2.1.1
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      15  FalsePositives(x-verified): 0
Root Cause:      wp_send_json_success( maybe_unserialize( get_option( 'spsg_floating_notification
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
