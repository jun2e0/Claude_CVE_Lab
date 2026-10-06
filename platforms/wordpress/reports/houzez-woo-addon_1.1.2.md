# Vulnerability Scan Report — `houzez-woo-addon` v1.1.2

- Generated: 2026-10-06 06:24:21Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10a143be817bc2b6d54fe3c2a16ab0de29efc0420e64999e421faeacbdb41b12`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `includes/payment.php:226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/payment.php:64` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler houzez_perlist_woo_pay is [NO-GUARD | HIGH] with guard=wp_ajax_houzez_perlist_woo_pay,wp_ajax_mopriv_houzez_perlist_woo_pay and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/payment.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler houzez_woo_pay_package is [NO-GUARD | HIGH] with guard=wp_ajax_houzez_woo_pay_package,wp_ajax_mopriv_houzez_woo_pay_package and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          houzez-woo-addon
Version:         1.1.2
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_post_meta( $product_id, '_price', $pack_price ); //''
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
