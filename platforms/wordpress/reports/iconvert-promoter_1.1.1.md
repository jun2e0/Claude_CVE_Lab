# Vulnerability Scan Report — `iconvert-promoter` v1.1.1

- Generated: 2026-07-27 02:46:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `586ac13f915b3ad6382d3bdf0eb9dcd42ff075c43e56f9aef8949bde2bdd44dd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `Core/Admin/Pages/Promos.php:291` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Core/Admin/Pages/Promos.php
+++ b/Core/Admin/Pages/Promos.php
@@ -291 +291 @@
+// FIX: json_decode($displayConditions) OR unserialize($displayConditions, ['allowed_classes' => false])
 $displayConditions = unserialize( $metadataPost['display_conditions'][0] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `Core/Admin/Actions/EmailListActions.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iconvertpr_email_lists_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Core/Admin/Actions/SubscriberActions.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iconvertpr_subscribers_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Core/Admin/Actions/Ajax/PromoAjaxActions.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iconvertpr_update_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax updatePopup() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Core/Admin/Actions/Ajax/PromoAjaxActions.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iconvertpr_delete_campaign`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deleteCampaign() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Core/Admin/Actions/Ajax/PromoAjaxActions.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iconvertpr_promo_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax updateStatus() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Core/Frontend/Actions/Ajax/AnalyticsAjaxActions.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:iconvertpr_promo_analytics`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler promo_analytics() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/templates/pages/promos-list.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/pages/promos-list.php
+++ b/admin/templates/pages/promos-list.php
@@ -19 +19 @@
+			// FIX: esc_html( $_GET['search-campaign'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="search-campaign" value="<?php echo esc_attr( isset( $_GET['search-campaign'] ) ? wp_unslash( $_GET['search-campaign'] ) : '' ); ?>" id="cs-search-campaign" placeholder="<?php esc_attr_e( 'Search campaign…', 'iconvert-promoter' ); ?>">
```

---

```
======================================
Round Summary

Target:          iconvert-promoter
Version:         1.1.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $displayConditions = unserialize( $metadataPost['display_conditions'][0] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
