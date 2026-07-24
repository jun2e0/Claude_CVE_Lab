# Vulnerability Scan Report — `back-in-stock-notifier-for-woocommerce` v7.3.2

- Generated: 2026-07-24 07:26:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85c8379726a8642003aef38872aea791ee76ab1d8e31e2feaeeb842d29fccb95`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/class-ajax.php:375` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ajax.php
+++ b/includes/class-ajax.php
@@ -375 +375 @@
+							// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 							echo do_shortcode( $this->subscribe_form_shortcode( $_POST ) );
```

### 🔵 XSS — `includes/class-ajax.php:382` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ajax.php
+++ b/includes/class-ajax.php
@@ -382 +382 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo do_shortcode( $this->subscribe_form_shortcode( $_POST ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-status.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cwginstock_backend_ui`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax change_backend_ui() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/admin/class-post-type.php:668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-post-type.php
+++ b/includes/admin/class-post-type.php
@@ -668 +668 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 				wp_redirect( wp_unslash( $_SERVER['HTTP_REFERER'] ) );
```

---

```
======================================
Round Summary

Target:          back-in-stock-notifier-for-woocommerce
Version:         7.3.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo do_shortcode( $this->subscribe_form_shortcode( $_POST ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
