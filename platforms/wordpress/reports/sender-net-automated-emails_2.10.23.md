# Vulnerability Scan Report — `sender-net-automated-emails` v2.10.23

- Generated: 2026-07-20 15:48:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `835ed743ff9f3466d69e97630b816e934433373d616bcda033483de40a20a108`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/Sender_Carts.php:1149` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/Sender_Carts.php
+++ b/includes/Sender_Carts.php
@@ -1149 +1149 @@
+        // FIX: json_decode($cartData) OR unserialize($cartData, ['allowed_classes' => false])
         $cartData = unserialize($cart->cart_data);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Sender_Carts.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:trigger_backend_hook`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax triggerEmailCheckout() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sender-net-automated-emails
Version:         2.10.23
Finding:         deserialize via unserialize
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $cartData = unserialize($cart->cart_data);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
