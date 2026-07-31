# Vulnerability Scan Report — `woo-cart-abandonment-recovery` v2.1.3

- Generated: 2026-07-31 05:55:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `da6999bfffde9ace9801467d8c2441a82a2c76212a4696cb3d2ede021cc95cb7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 9 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `modules/cart-abandonment/classes/class-cartflows-ca-tracking.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cartflows_save_cart_abandonment_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_cart_abandonment_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cartflows_save_cart_abandonment_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/cart-abandonment/classes/class-cartflows-ca-tracking.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cartflows_save_cart_abandonment_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_cart_abandonment_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `modules/cart-abandonment/classes/class-cartflows-ca-email-templates-table.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/cart-abandonment/classes/class-cartflows-ca-email-templates-table.php
+++ b/modules/cart-abandonment/classes/class-cartflows-ca-email-templates-table.php
@@ -282 +282 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query(
```

### ⚫ SQLI — `modules/cart-abandonment/classes/class-cartflows-ca-order-table.php:347` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/cart-abandonment/classes/class-cartflows-ca-order-table.php
+++ b/modules/cart-abandonment/classes/class-cartflows-ca-order-table.php
@@ -347 +347 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query(
```

### ⚫ SQLI — `modules/cart-abandonment/classes/class-cartflows-ca-order-table.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/cart-abandonment/classes/class-cartflows-ca-order-table.php
+++ b/modules/cart-abandonment/classes/class-cartflows-ca-order-table.php
@@ -352 +352 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query(
```

### ⚫ LFI — `admin/inc/wcar-admin.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wcar-admin.php
+++ b/admin/inc/wcar-admin.php
@@ -424 +424 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input       = file_get_contents( 'php://input' ); // phpcs:ignore WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsRemoteFile
```

### ⚫ BROKEN_ACCESS_CONTROL — `modules/cart-abandonment/classes/class-cartflows-ca-setting-functions.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:cartflows_skip_cart_tracking_gdpr`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler skip_cart_tracking_by_gdpr() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cartflows_skip_cart_tracking_gdpr'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `modules/cart-abandonment/classes/class-cartflows-ca-setting-functions.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:cartflows_skip_cart_tracking_gdpr`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax skip_cart_tracking_by_gdpr() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-cart-abandonment-recovery
Version:         2.1.3
Finding:         broken_access_control via unauth-ajax:cartflows_save_cart_abandonment_data
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      cartflows_save_cart_abandonment_data -> save_cart_abandonment_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
