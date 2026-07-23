# Vulnerability Scan Report — `woo-gift-cards-lite` v3.2.8

- Generated: 2026-07-23 09:15:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38ae3ca2666c11cb55972aba199342ed8f2fe7d99bdbfe0ec24b2c89d3bb70c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-makewebbetter-onboarding-helper.php:135` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:send_onboarding_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler send_onboarding_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wps_onboarding_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-makewebbetter-onboarding-helper.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-makewebbetter-onboarding-helper.php:134` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:send_onboarding_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax send_onboarding_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-makewebbetter-onboarding-helper.php:138` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax skip_onboarding_popup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/class-wps-wgm-giftcard-report-list.php:562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-wps-wgm-giftcard-report-list.php
+++ b/admin/partials/class-wps-wgm-giftcard-report-list.php
@@ -562 +562 @@
+	// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_REQUEST['page'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) : '' ); ?>">
```

---

```
======================================
Round Summary

Target:          woo-gift-cards-lite
Version:         3.2.8
Finding:         broken_access_control via unauth-ajax:send_onboarding_data
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      send_onboarding_data -> send_onboarding_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
