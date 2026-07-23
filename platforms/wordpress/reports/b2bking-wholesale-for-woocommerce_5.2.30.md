# Vulnerability Scan Report — `b2bking-wholesale-for-woocommerce` v5.2.30

- Generated: 2026-07-23 07:41:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7df3c6eeae2fe328875aa1879887af6a65901b6f9f36cf5b6af37056d73956fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 12 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_activate_woocommerce_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_activate_woocommerce_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:113` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_groups_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_groups_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_groupsrules_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_groupsrules_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_quotefields_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_quotefields_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:119` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_customers_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_customers_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:120` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_conversations_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_conversations_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:121` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_rules_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_rules_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:122` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_roles_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_roles_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_fields_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_fields_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_offers_howto_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_offers_howto_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_review_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_review_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-b2bking.php:128` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:b2bking_dismiss_review_admin_notice_temporary`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax b2bking_dismiss_review_admin_notice_temporary() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-b2bking.php:922` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-b2bking.php
+++ b/includes/class-b2bking.php
@@ -922 +922 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST[ $_redirect ], home_url() ) )
 				wp_redirect( admin_url( 'edit-comments.php?p=' . absint( $_REQUEST[ $_redirect ] ) ) );
```

### ⚫ XSS — `admin/class-b2bking-admin.php:8253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-b2bking-admin.php
+++ b/admin/class-b2bking-admin.php
@@ -8253 +8253 @@
+				// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html($_GET['s']);
```

### ⚫ XSS — `includes/class-b2bking.php:1082` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-b2bking.php
+++ b/includes/class-b2bking.php
@@ -1082 +1082 @@
+		// FIX: esc_html( $_REQUEST['post_status'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="post_status" class="post_status_page" value="<?php echo ! empty( $_REQUEST['post_status'] ) ? esc_attr( $_REQUEST['post_status'] ) : 'all'; ?>" />
```

### ⚫ XSS — `includes/class-b2bking.php:1086` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-b2bking.php
+++ b/includes/class-b2bking.php
@@ -1086 +1086 @@
+		// FIX: esc_html( $_REQUEST['author'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="author" value="<?php echo esc_attr( $_REQUEST['author'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          b2bking-wholesale-for-woocommerce
Version:         5.2.30
Finding:         broken_access_control via authed-ajax:b2bking_dismiss_activate_woocommerce_admin_notice
Status:          authz_review
Candidates:      12  FalsePositives(x-verified): 4
Root Cause:      wp_ajax_b2bking_dismiss_activate_woocommerce_admin_notice -> b2bking_dismiss_act
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
