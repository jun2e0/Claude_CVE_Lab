# Vulnerability Scan Report — `easy-accordion-free` v3.1.8

- Generated: 2026-07-24 12:17:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7e934c370ad2481a86d6c328c8ff25d3c54ab5d575d6e2c145b123b682e18433`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `Blocks/Blocks_Init.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sp_eab_color_settings_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sp_eab_color_settings_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Blocks/Includes/Blocks_Query.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:eab_all_post_query`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler eab_all_post_query() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sp_easy_accordion_block_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/Dashboard/class-eap-admin-dashboard.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sp_eab_admin_option_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sp_eab_admin_option_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/Dashboard/class-eap-admin-dashboard.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sp_eab_hide_upgrade_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sp_eab_hide_upgrade_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/class-easy-accordion-import-export.php:287` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-easy-accordion-import-export.php
+++ b/includes/class-easy-accordion-import-export.php
@@ -287 +287 @@
+							// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 							$data = unserialize( $data, array( 'allowed_classes' => false ) );
```

### ⚫ DESERIALIZE — `includes/class-easy-accordion-import-export.php:397` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-easy-accordion-import-export.php
+++ b/includes/class-easy-accordion-import-export.php
@@ -397 +397 @@
+					// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 					$data = unserialize( $data, array( 'allowed_classes' => false ) );
```

---

```
======================================
Round Summary

Target:          easy-accordion-free
Version:         3.1.8
Finding:         broken_access_control via authed-ajax:sp_eab_color_settings_ajax
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_sp_eab_color_settings_ajax -> sp_eab_color_settings_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
