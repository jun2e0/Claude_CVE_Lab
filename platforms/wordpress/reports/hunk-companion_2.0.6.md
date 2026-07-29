# Vulnerability Scan Report — `hunk-companion` v2.0.6

- Generated: 2026-07-29 04:38:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20e82232548214fb8477e408e50bc053e23776b1f881315a0fce5dbb9085970e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `almaira-shop/almaira-shop-admin/woo-function.php:460` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/almaira-shop/almaira-shop-admin/woo-function.php
+++ b/almaira-shop/almaira-shop-admin/woo-function.php
@@ -460 +460 @@
+// FIX: esc_html( $cate_product )   /* or esc_attr / wp_kses_post depending on context */
 echo $cate_product .= almaira_shop_category_product_loop($category_product,$args);
```

### 🟡 XSS — `open-mart/open-mart-admin/woo/woo-ajax-function.php:77` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/open-mart/open-mart-admin/woo/woo-ajax-function.php
+++ b/open-mart/open-mart-admin/woo/woo-ajax-function.php
@@ -77 +77 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo open_mart_product_filter_loop($args);
```

### ⚪ LFI — `almaira-shop/almaira-shop-admin/woo-function.php:123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/almaira-shop/almaira-shop-admin/woo-function.php
+++ b/almaira-shop/almaira-shop-admin/woo-function.php
@@ -123 +123 @@
+            // FIX: use an allowlist; validate_file($term_id) and restrict to a known base dir
             'include'    => $term_id
```

### ⚪ LFI — `almaira-shop/almaira-shop-admin/woo-function.php:172` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/almaira-shop/almaira-shop-admin/woo-function.php
+++ b/almaira-shop/almaira-shop-admin/woo-function.php
@@ -172 +172 @@
+            // FIX: use an allowlist; validate_file($term_id) and restrict to a known base dir
             'include'    => $term_id
```

### ⚪ LFI — `almaira-shop/almaira-shop-admin/woo-function.php:240` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/almaira-shop/almaira-shop-admin/woo-function.php
+++ b/almaira-shop/almaira-shop-admin/woo-function.php
@@ -240 +240 @@
+            // FIX: use an allowlist; validate_file($term_id) and restrict to a known base dir
             'include'    => $term_id
```

### 🟣 BROKEN_ACCESS_CONTROL — `gogolite/admin/gogo-admin.php:307` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:hunk_companion_portfolio_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'hunk_companion_portfolio_ajax' -> hunk_companion_portfolio_ajax() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `th-shop-mania/elemento-simple-post/ajx.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:elemento_simple_post`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler elemento_simple_post() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hunk-companion
Version:         2.0.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      echo $cate_product .= almaira_shop_category_product_loop($category_product,$args
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
