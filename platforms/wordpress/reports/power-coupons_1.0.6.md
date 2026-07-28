# Vulnerability Scan Report — `power-coupons` v1.0.6

- Generated: 2026-07-28 01:31:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b289abdd5b31a8ae609e47c9bc659982b6e74b642f53a6d148e59f6c45ed694`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/class-power-coupons-cart-controller.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:power_coupons_apply_coupons`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler apply_coupon() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['power-coupons-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/class-power-coupons-cart-controller.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:power_coupons_remove_coupon`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler remove_coupon() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['power-coupons-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/class-power-coupons-cart-controller.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:power_coupons_apply_coupons`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax apply_coupon() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `admin/class-power-coupons-admin-settings.php:969` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-power-coupons-admin-settings.php
+++ b/admin/class-power-coupons-admin-settings.php
@@ -969 +969 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input       = file_get_contents( 'php://input' );
```

### ⚫ LFI — `admin/class-power-coupons-admin-settings.php:1062` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-power-coupons-admin-settings.php
+++ b/admin/class-power-coupons-admin-settings.php
@@ -1062 +1062 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          power-coupons
Version:         1.0.6
Finding:         broken_access_control via unauth-ajax:power_coupons_apply_coupons
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      power_coupons_apply_coupons -> apply_coupon()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
