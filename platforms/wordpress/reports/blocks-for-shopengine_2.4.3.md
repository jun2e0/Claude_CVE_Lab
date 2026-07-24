# Vulnerability Scan Report — `blocks-for-shopengine` v2.4.3

- Generated: 2026-07-24 18:29:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5b5a5044622eda5d4597e2b65e8b573eb082a1189be790a434407a58eb4ac1c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `gutenova/BlockManager.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gutenova_store_css`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler store_css() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['editor_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `gutenova/BlockManager.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenova_store_css`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax store_css() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `blocks/account-form-login/screen.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/account-form-login/screen.php
+++ b/blocks/account-form-login/screen.php
@@ -52 +52 @@
+                        // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?php echo (!empty($_POST['username']) && !empty($_POST['woocommerce-login-nonce']) && wp_verify_nonce(sanitize_text_field( wp_unslash($_POST['woocommerce-login-nonce']) ), "woocommerce-login")) ? esc_attr(sanitize_text_field(wp_unslash($_POST['username']))) : ''; ?>"/>
```

### ⚫ XSS — `blocks/account-form-register/screen.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/account-form-register/screen.php
+++ b/blocks/account-form-register/screen.php
@@ -38 +38 @@
+                            // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo esc_attr( sanitize_email( wp_unslash( $_POST['username'] ) ) );
```

### ⚫ XSS — `blocks/account-form-register/screen.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/account-form-register/screen.php
+++ b/blocks/account-form-register/screen.php
@@ -50 +50 @@
+                        // FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo esc_attr( sanitize_email( wp_unslash( $_POST['email'] ) ) );
```

---

```
======================================
Round Summary

Target:          blocks-for-shopengine
Version:         2.4.3
Finding:         broken_access_control via unauth-ajax:gutenova_store_css
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      gutenova_store_css -> store_css()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
