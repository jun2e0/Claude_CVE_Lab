# Vulnerability Scan Report — `themehunk-customizer` v2.8.7

- Generated: 2026-08-28 13:02:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f078464b311bc9b569a68d534e75275d124e2af1fb094e8d23c601bfa656b356`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 4 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `shopline/woo/ajax-woocommerce.php:103` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shopline/woo/ajax-woocommerce.php
+++ b/shopline/woo/ajax-woocommerce.php
@@ -103 +103 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="shopline-popup-boxes">
```

### 🟣 BROKEN_ACCESS_CONTROL — `shopline/woo/ajax-woocommerce.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:shopline_popup_product`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler shopline_popup_product() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `amaz-store/amaz-store-admin/woo/amaz-store-admin.php:272` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV, key=_sale_price)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `big-store/big-store-admin/woo/big-store-admin.php:305` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV, key=_sale_price)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `jot-shop/jot-shop-admin/woo/jot-shop-admin.php:294` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV, key=_sale_price)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `m-shop/m-shop-admin/woo/m-shop-admin.php:366` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV, key=_sale_price)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          themehunk-customizer
Version:         2.8.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      echo '<div id="shopline-popup-boxes">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
