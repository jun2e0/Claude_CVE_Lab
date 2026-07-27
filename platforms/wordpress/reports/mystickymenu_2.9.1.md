# Vulnerability Scan Report — `mystickymenu` v2.9.1

- Generated: 2026-07-27 09:38:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf7838f6d3a8fba6ebd549153cf4e86a49dda510013c246e1014440eb44c442c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `mystickymenu-leads.php:26` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/mystickymenu-leads.php
+++ b/mystickymenu-leads.php
@@ -26 +26 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
 $total             	= $wpdb->get_var( $total_query );
```

### 🟡 SQLI — `mystickymenu-leads.php:31` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/mystickymenu-leads.php
+++ b/mystickymenu-leads.php
@@ -31 +31 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result         	= $wpdb->get_results( $query );
```

### 🟡 XSS — `mystickymenu-leads.php:118` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/mystickymenu-leads.php
+++ b/mystickymenu-leads.php
@@ -118 +118 @@
+// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 <a class="text-[#1d2327]!" target="_blank" href="<?php echo admin_url( 'admin.php?page=my-stickymenu-welcomebar&widget=' . $res->widget_id );?>">
```

### 🟡 XSS — `mystickymenu-leads.php:163` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/mystickymenu-leads.php
+++ b/mystickymenu-leads.php
@@ -163 +163 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo paginate_links( array(
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-email-signup.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sticky_menu_update_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mystickymenu.php:1359` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stickymenu_contact_lead_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler stickymenu_contact_lead_form() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mystickymenu.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mystickymenu_update_popup_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mystickymenu_popup_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mystickymenu.php:1358` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stickymenu_contact_lead_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax stickymenu_contact_lead_form() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/email-signup.php:385` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/email-signup.php
+++ b/admin/email-signup.php
@@ -385 +385 @@
-                <input type="email" value="<?php echo esc_attr($email) ?>" name="myStickymenu_update_email" id="myStickymenu_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'mystickymenu') ?>" required>  
+                // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
+                <input type="email" value="<?php echo esc_attr($email) ?>" name="myStickymenu_update_email" id="myStickymenu_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'mystickymenu') ?>" required>
```

### ⚫ XSS — `mystickymenu-leads.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mystickymenu-leads.php
+++ b/mystickymenu-leads.php
@@ -75 +75 @@
+                            // FIX: esc_html( $_GET['search-contact'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="search" id="post-search-input" class="search-input" name="search-contact" value="<?php echo (isset($_GET['search-contact']) && $_GET['search-contact'] != '') ? esc_attr($_GET['search-contact']) : ''; ?>" placeholder="Search by name, email, phone, widget name">
```

---

```
======================================
Round Summary

Target:          mystickymenu
Version:         2.9.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      $total             	= $wpdb->get_var( $total_query );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
