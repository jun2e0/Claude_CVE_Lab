# Vulnerability Scan Report — `woo-pensopay` v7.2.3

- Generated: 2026-07-29 06:15:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d6011f0a86f0fe606b882dad89778b435ea7ed51a7d748ec365a22b2b34d19bf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### ⚪ XSS — `classes/woocommerce-pensopay-virtualterminal-payment.php:220` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/woocommerce-pensopay-virtualterminal-payment.php
+++ b/classes/woocommerce-pensopay-virtualterminal-payment.php
@@ -220 +220 @@
+                // FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
                 echo sprintf('<a href="%s">%s</a>', get_edit_post_link($post_id), $this->get_post_data('order_id'));
```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pensopay.php:295` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pensopay_flush_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax ajax_flush_cache() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `woocommerce-pensopay.php:1017` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/woocommerce-pensopay.php
+++ b/woocommerce-pensopay.php
@@ -1017 +1017 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( "php://input" );
```

### ⚫ OPEN_REDIRECT — `classes/modules/woocommerce-pensopay-admin-orders-lists-table.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/woocommerce-pensopay-admin-orders-lists-table.php
+++ b/classes/modules/woocommerce-pensopay-admin-orders-lists-table.php
@@ -135 +135 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `classes/modules/woocommerce-pensopay-admin-orders-lists-table.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/woocommerce-pensopay-admin-orders-lists-table.php
+++ b/classes/modules/woocommerce-pensopay-admin-orders-lists-table.php
@@ -154 +154 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `classes/modules/woocommerce-pensopay-admin-orders-lists-table.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/woocommerce-pensopay-admin-orders-lists-table.php
+++ b/classes/modules/woocommerce-pensopay-admin-orders-lists-table.php
@@ -185 +185 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `woocommerce-pensopay.php:1577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocommerce-pensopay.php
+++ b/woocommerce-pensopay.php
@@ -1577 +1577 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 						wp_redirect( $_SERVER['HTTP_REFERER'] );
```

---

```
======================================
Round Summary

Target:          woo-pensopay
Version:         7.2.3
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 5
Root Cause:      echo sprintf('<a href="%s">%s</a>', get_edit_post_link($post_id), $this->get_pos
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
