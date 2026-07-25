# Vulnerability Scan Report — `wp-discussion-board` v2.5.9

- Generated: 2026-07-25 02:59:35Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `7cb958981a6399b518a7a0ee48e7bd3a206d86e942fc1d0a1269d56ee6ed8b0a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-ct-db-notifications.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_optout_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_optout_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/admin/class-admin-notices.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/admin/class-admin.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctdb_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ctdb_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/classes/class-ct-db-registration.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-ct-db-registration.php
+++ b/includes/classes/class-ct-db-registration.php
@@ -352 +352 @@
+											// FIX: esc_html( $field['id'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input name="<?php echo esc_attr($field['id']); ?>" id="<?php echo esc_attr($field['id']); ?>" class="<?php echo esc_attr($field['class']); ?> <?php echo esc_attr($field['id']); ?>" type="<?php echo esc_attr($field['type']); ?>" value="<?php echo esc_attr($value); ?>" />
```

### ⚫ XSS — `includes/classes/class-ct-db-registration.php:359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-ct-db-registration.php
+++ b/includes/classes/class-ct-db-registration.php
@@ -359 +359 @@
+											// FIX: esc_html( $field['id'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input name="<?php echo esc_attr($field['id']); ?>" id="<?php echo esc_attr($field['id']); ?>" class="<?php echo esc_attr($field['class']); ?> <?php echo esc_attr($field['id']); ?>" type="checkbox" value="yes" <?php checked('yes', $value); ?> />
```

### ⚫ XSS — `includes/classes/class-ct-db-registration.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-ct-db-registration.php
+++ b/includes/classes/class-ct-db-registration.php
@@ -368 +368 @@
+											// FIX: esc_html( $field['id'] )   /* or esc_attr / wp_kses_post depending on context */
 											<textarea name="<?php echo esc_attr($field['id']); ?>" id="<?php echo esc_attr($field['id']); ?>" class="<?php echo esc_attr($field['class']); ?> <?php echo esc_attr($field['id']); ?>"><?php echo esc_attr($value); ?></textarea>
```

---

```
======================================
Round Summary

Target:          wp-discussion-board
Version:         2.5.9
Finding:         broken_access_control via authed-ajax:update_optout_status
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_update_optout_status -> update_optout_status()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
