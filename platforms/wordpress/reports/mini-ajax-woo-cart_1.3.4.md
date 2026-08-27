# Vulnerability Scan Report — `mini-ajax-woo-cart` v1.3.4

- Generated: 2026-08-27 00:22:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fba839a8fbbb0c3b721b600fc926957eb93e7634e78bf8b1bca8b7607943b658`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `classes/frontend-class.php:296` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REQUEST in cart_remove_item - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mini-ajax-woo-cart
Version:         1.3.4
Finding:         auth_bypass via secret compared with == not hash_equals
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ($cart_item['product_id'] == $_POST['cart_item_id'] && $cart_item_key == $_PO
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
