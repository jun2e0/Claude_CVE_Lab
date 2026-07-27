# Vulnerability Scan Report — `woo-lucky-wheel` v1.2.1

- Generated: 2026-07-27 13:15:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5343ba3fd2db355c3fc142777f968034d7eb6f8e583eb241ee39e1f26caf93fa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/admin.php:1121` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -1121 +1121 @@
+                               // FIX: esc_html( $coupon_type[ $count ] )   /* or esc_attr / wp_kses_post depending on context */
                                class="coupon_amount <?php echo ( $coupon_type[ $count ] == 'non' ) ? 'coupon-amount-readonly' : ''; ?>"
```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/frontend.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wlwl_get_email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler get_email() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['woocommerce_lucky_wheel_nonce_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/frontend.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wlwl_get_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax get_email() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/admin.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -1101 +1101 @@
+                // FIX: esc_html( $coupon_type[ $count ] )   /* or esc_attr / wp_kses_post depending on context */
                 <tr class="wheel_col <?php echo esc_attr( "wheel_col-{$coupon_type[ $count ]}" ); ?>">
```

---

```
======================================
Round Summary

Target:          woo-lucky-wheel
Version:         1.2.1
Finding:         xss via echo
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      class="coupon_amount <?php echo ( $coupon_type[ $count ] == 'non' ) ? 'coupon-am
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
