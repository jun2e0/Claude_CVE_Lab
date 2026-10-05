# Vulnerability Scan Report — `frontend-dashboard-custom-post` v3.0.2

- Generated: 2026-10-05 22:36:26Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a5fb60a9679a38c66786df295c14ec474298bcd8431bd01c744ed33ddc77717`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `menu/class-fed-cp-custom-posts.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/menu/class-fed-cp-custom-posts.php
+++ b/menu/class-fed-cp-custom-posts.php
@@ -80 +80 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'fed_cp_custom_posts', $pt );
```

### 🟢 OPTIONS_WRITE — `menu/class-fed-cp-custom-posts.php:134` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/menu/class-fed-cp-custom-posts.php
+++ b/menu/class-fed-cp-custom-posts.php
@@ -134 +134 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'fed_cp_custom_posts', $old_cpt );
```

### 🔵 XSS — `menu/class-fed-cp-menu.php:1747` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/menu/class-fed-cp-menu.php
+++ b/menu/class-fed-cp-menu.php
@@ -1747 +1747 @@
+										// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 										<?php echo fed_render_post_editor( $post->post_content, 'post_content', $post->post_type ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### ⚪ XSS — `menu/class-fed-cp-menu.php:1562` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/menu/class-fed-cp-menu.php
+++ b/menu/class-fed-cp-menu.php
@@ -1562 +1562 @@
+									// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 									echo fed_get_dashboard_display_categories( $post, $category );
```

### ⚪ XSS — `menu/class-fed-cp-menu.php:1585` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/menu/class-fed-cp-menu.php
+++ b/menu/class-fed-cp-menu.php
@@ -1585 +1585 @@
+									// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 									echo fed_get_dashboard_display_tags( $post, $tag );
```

### 🟣 BROKEN_ACCESS_CONTROL — `menu/class-fed-cp-custom-posts.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fed_cp_add_custom_post_type`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fed_cp_add_custom_post_type_store() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `menu/class-fed-cp-menu.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fed_cp_admin_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fed_cp_admin_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `menu/class-fed-cp-taxonomies.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fed_cp_add_custom_taxonomies`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fed_cp_add_custom_taxonomies() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `menu/class-fed-cp-menu.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler fed_dashboard_add_edit_post is [NO-GUARD | HIGH] with guard=wp_ajax_fed_dashboard_add_edit_post and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          frontend-dashboard-custom-post
Version:         3.0.2
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      update_option( 'fed_cp_custom_posts', $pt );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
