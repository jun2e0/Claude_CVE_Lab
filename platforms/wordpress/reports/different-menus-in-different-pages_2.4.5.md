# Vulnerability Scan Report — `different-menus-in-different-pages` v2.4.5

- Generated: 2026-08-10 11:27:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa58296ad78ba70eeacb6a745edc486c9ee923d7d1b23316e01564dae381d768`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `admin/includes/AjaxRequests/save-different-menu-conditions.php:37` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/AjaxRequests/save-different-menu-conditions.php
+++ b/admin/includes/AjaxRequests/save-different-menu-conditions.php
@@ -37 +37 @@
+// FIX: json_decode($name) OR unserialize($name, ['allowed_classes' => false])
 $name = unserialize($name);
```

### 🟢 XSS — `admin/includes/menu-item-settings.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/menu-item-settings.php
+++ b/admin/includes/menu-item-settings.php
@@ -105 +105 @@
+// FIX: esc_html( $different_menu_redirect_after )   /* or esc_attr / wp_kses_post depending on context */
 <p class="different-menu-item redirect-after-to-custom-url description description-wide" style="display: <?php echo $different_menu_redirect_after == "custom" ? 'block': 'none'; ?>">
```

### 🟢 XSS — `admin/includes/menu-item-settings.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/menu-item-settings.php
+++ b/admin/includes/menu-item-settings.php
@@ -114 +114 @@
+// FIX: esc_html( $who_will_see_the_link )   /* or esc_attr / wp_kses_post depending on context */
 <div class="diffrent-menu-item-shortcode-btn for-logged-in-users" sub-settings-for="logged_in_users" style="display: <?php echo $who_will_see_the_link == "logged_in_users" ? 'block' : 'none'; ?>"><button class="button insert-user-shortcode">Insert shortcode</button></div>
```

### 🟢 XSS — `admin/includes/menu-item-settings.php:137` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/menu-item-settings.php
+++ b/admin/includes/menu-item-settings.php
@@ -137 +137 @@
+// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 <p class="different-menu-item avatar-border-radius description description-wide" style="display: <?php echo strpos(get_the_title($item_id), '{avatar}') !== false && $user_avatar_border_radius_type == "border-radius" ? 'block': 'none'; ?>">
```

### 🟢 XSS — `admin/includes/menu-item-settings.php:158` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/menu-item-settings.php
+++ b/admin/includes/menu-item-settings.php
@@ -158 +158 @@
+// FIX: esc_html( $who_will_see_the_link )   /* or esc_attr / wp_kses_post depending on context */
 <p class="different-menu-item for-logged-in-users description  description-wide" style="display: <?php echo $who_will_see_the_link == "logged_in_users" ? 'block' : 'none'; ?>">
```

### 🟢 XSS — `admin/includes/menu-item-settings.php:171` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/menu-item-settings.php
+++ b/admin/includes/menu-item-settings.php
@@ -171 +171 @@
+// FIX: esc_html( $who_will_see_the_link )   /* or esc_attr / wp_kses_post depending on context */
 <p class="different-menu-item user-roles for-logged-in-users description  description-wide" style="display: <?php echo $who_will_see_the_link == "logged_in_users" ? 'block' : 'none'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-different-menus-for-different-page-admin.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dmidp_notice_has_clicked`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dmidp_notice_has_clicked() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          different-menus-in-different-pages
Version:         2.4.5
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $name = unserialize($name);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
