# Vulnerability Scan Report — `athemes-addons-for-elementor-lite` v1.1.9

- Generated: 2026-07-23 07:42:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8db43f75c5ad5eb4753ee90175a490ec42fdbeff55ec2a57c35472827b8943f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classes/class-athemes-addons-ajax-callbacks.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aafe_product_filter`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler product_filter() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['aafe-product-filter-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classes/class-athemes-addons-posts-helper.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:athemes_addons_update_posts_filter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_posts_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/pages/page-dashboard.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/page-dashboard.php
+++ b/admin/pages/page-dashboard.php
@@ -266 +266 @@
+			// FIX: esc_html( $aafe_tab_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="<?php echo esc_attr( $aafe_tab_id ); ?>" class="athemes-addons-dashboard-tab-page <?php echo ( ( isset( $_GET['section'] ) && $_GET['section'] === $aafe_tab_id ) || !isset( $_GET['section'] ) && 'widgets' === $aafe_tab_id ) ? 'active' : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended  ?>">
```

---

```
======================================
Round Summary

Target:          athemes-addons-for-elementor-lite
Version:         1.1.9
Finding:         broken_access_control via unauth-ajax:aafe_product_filter
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      aafe_product_filter -> product_filter()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
