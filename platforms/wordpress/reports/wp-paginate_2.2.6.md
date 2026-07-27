# Vulnerability Scan Report — `wp-paginate` v2.2.6

- Generated: 2026-07-27 02:45:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d69959591b1947db0a537af7d2f113b09944649b957cc2c4e2c3b67f1ca55513`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wp-paginate.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpp_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpp_dismiss_notice() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-paginate.php:126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpp_set_review_later`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpp_set_review_later() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-paginate.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpp_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpp_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-paginate.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpp_set_review_later`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpp_set_review_later() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `wp-paginate.php:621` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-paginate.php
+++ b/wp-paginate.php
@@ -621 +621 @@
+	// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab<?php if ( ! isset( $_GET['action'] ) ) echo ' nav-tab-active'; ?>" href="options-general.php?page=wp-paginate.php"><?php esc_html_e( 'Settings', 'wp-paginate' ); ?></a>
```

### ⚫ XSS — `wp-paginate.php:622` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-paginate.php
+++ b/wp-paginate.php
@@ -622 +622 @@
+	// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab <?php if ( isset( $_GET['action'] ) && 'custom_css' == $_GET['action'] ) echo ' nav-tab-active'; ?>" href="options-general.php?page=wp-paginate.php&amp;action=custom_css"><?php esc_html_e( 'Custom CSS', 'wp-paginate' ); ?></a>
```

### ⚫ XSS — `wp-paginate.php:623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-paginate.php
+++ b/wp-paginate.php
@@ -623 +623 @@
+	// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab <?php if ( isset( $_GET['action'] ) && 'upgrade_to_pro' == $_GET['action'] ) echo ' nav-tab-active'; ?>" href="options-general.php?page=wp-paginate.php&amp;action=upgrade_to_pro"><?php esc_html_e( 'Upgrade to Pro', 'wp-paginate' ); ?></a>
```

---

```
======================================
Round Summary

Target:          wp-paginate
Version:         2.2.6
Finding:         broken_access_control via unauth-ajax:wpp_dismiss_notice
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      wpp_dismiss_notice -> wpp_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
