# Vulnerability Scan Report — `likebtn-like-button` v2.6.60

- Generated: 2026-07-30 00:01:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3571f34f39c8ac5a096805bee8b1d3d03ada5c160ec951bf247831dc1efae1b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 XSS — `likebtn_like_button.php:1885` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -1885 +1885 @@
-                        <?php echo ($_GET['page'] == 'likebtn_buttons' ? 
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
+                        <?php echo ($_GET['page'] == 'likebtn_buttons' ?
```

### 🟠 XSS — `likebtn_like_button.php:1896` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -1896 +1896 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="nav-tab <?php echo ($_GET['page'] == 'likebtn_buttons' ? 'nav-tab-active' : '') ?>" href="<?php echo admin_url() ?>admin.php?page=likebtn_buttons"><?php echo __('Buttons', 'likebtn-like-button') ?></a>
```

### 🟠 XSS — `likebtn_like_button.php:1897` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -1897 +1897 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="nav-tab <?php echo ($_GET['page'] == 'likebtn_settings' ? 'nav-tab-active' : '') ?>" href="<?php echo admin_url() ?>admin.php?page=likebtn_settings"><?php echo __('Settings', 'likebtn-like-button') ?></a>
```

### 🟠 XSS — `likebtn_like_button.php:1898` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -1898 +1898 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="nav-tab <?php echo ($_GET['page'] == 'likebtn_statistics' ? 'nav-tab-active' : '') ?>" href="<?php echo admin_url() ?>admin.php?page=likebtn_statistics"><?php echo __('Statistics', 'likebtn-like-button') ?></a>
```

### 🟠 XSS — `likebtn_like_button.php:1899` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -1899 +1899 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="nav-tab <?php echo ($_GET['page'] == 'likebtn_votes' ? 'nav-tab-active' : '') ?>" href="<?php echo admin_url() ?>admin.php?page=likebtn_votes"><?php echo __('Votes', 'likebtn-like-button') ?></a>
```

### 🟠 XSS — `likebtn_like_button.php:1900` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -1900 +1900 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="nav-tab <?php echo ($_GET['page'] == 'likebtn_reports' ? 'nav-tab-active' : '') ?>" href="<?php echo admin_url() ?>admin.php?page=likebtn_reports"><?php echo __('Reports', 'likebtn-like-button') ?></a>
```

### 🟠 XSS — `likebtn_like_button.php:1901` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -1901 +1901 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="nav-tab <?php echo ($_GET['page'] == 'likebtn_widget' ? 'nav-tab-active' : '') ?>" href="<?php echo admin_url() ?>admin.php?page=likebtn_widget"><?php echo __('Widgets', 'likebtn-like-button') ?></a>
```

### 🟠 XSS — `likebtn_like_button.php:1902` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -1902 +1902 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="nav-tab <?php echo ($_GET['page'] == 'likebtn_help' ? 'nav-tab-active' : '') ?>" href="<?php echo admin_url() ?>admin.php?page=likebtn_help"><?php echo __('Help') ?></a>
```

### 🟡 SQLI — `likebtn_like_button.php:3203` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -3203 +3203 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $statistics )   /* never interpolate raw */
 $statistics = $wpdb->get_results($query_prepared);
```

### 🟣 BROKEN_ACCESS_CONTROL — `likebtn_like_button.php:5332` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:likebtn_force_plan_sync`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler likebtn_force_plan_sync_callback() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `likebtn_like_button.php:6853` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:likebtn_event_handler`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler likebtn_event_handler() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['likebtn_event_handler'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `likebtn_like_button.php:7559` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:likebtn_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax likebtn_dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `likebtn_like_button.php:7212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -7212 +7212 @@
+        // FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($response);
```

### ⚫ SQLI — `likebtn_like_button.php:5869` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -5869 +5869 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $vote_list )   /* never interpolate raw */
 $vote_list = $wpdb->get_results($query_prepared, ARRAY_A);
```

### ⚫ XSS — `includes/tab_votes.php:441` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tab_votes.php
+++ b/includes/tab_votes.php
@@ -441 +441 @@
+            // FIX: esc_html( $_SERVER['QUERY_STRING'] )   /* or esc_attr / wp_kses_post depending on context */
             jQuery.getJSON('<?php echo admin_url('admin-ajax.php') ?>?action=likebtn_vgaph&nonce=<?php echo wp_create_nonce('likebtn_vgaph'); ?>&<?php echo esc_url($_SERVER['QUERY_STRING']) ?>', function(response) {
```

### ⚫ XSS — `includes/tab_votes.php:562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tab_votes.php
+++ b/includes/tab_votes.php
@@ -562 +562 @@
+            // FIX: esc_html( $_SERVER['QUERY_STRING'] )   /* or esc_attr / wp_kses_post depending on context */
             jQuery.getJSON('<?php echo admin_url('admin-ajax.php') ?>?action=likebtn_vgaph&level='+level+'&timestamp='+timestamp+'&nonce=<?php echo wp_create_nonce('likebtn_vgaph'); ?>&<?php echo esc_url($_SERVER['QUERY_STRING']) ?>', function(response) {
```

### ⚫ XSS — `includes/tab_votes.php:645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tab_votes.php
+++ b/includes/tab_votes.php
@@ -645 +645 @@
+        // FIX: esc_html( $_SERVER['QUERY_STRING'] )   /* or esc_attr / wp_kses_post depending on context */
         <form action="<?php echo admin_url('admin-ajax.php') ?>?action=likebtn_export_votes&<?php echo esc_url($_SERVER['QUERY_STRING']) ?>" method="post" target="_blank">
```

### ⚫ XSS — `likebtn_like_button.php:2843` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -2843 +2843 @@
+        // FIX: esc_html( $_SERVER['QUERY_STRING'] )   /* or esc_attr / wp_kses_post depending on context */
         <form action="<?php echo admin_url('admin-ajax.php') ?>?action=likebtn_export&<?php echo esc_attr($_SERVER['QUERY_STRING']) ?>" method="post" target="_blank">
```

### ⚫ OPEN_REDIRECT — `likebtn_like_button.php:3582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -3582 +3582 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
     wp_redirect(sanitize_url($_SERVER['REQUEST_URI']));
```

### ⚫ XSS — `likebtn_like_button.php:6789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -6789 +6789 @@
+    // FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
     echo json_encode( $response );
```

### ⚫ XSS — `likebtn_like_button.php:6833` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -6833 +6833 @@
+    // FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
     echo json_encode( $response );
```

### ⚫ SQLI — `likebtn_like_button.php:6930` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/likebtn_like_button.php
+++ b/likebtn_like_button.php
@@ -6930 +6930 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $vote )   /* never interpolate raw */
             $vote = $wpdb->get_row($wpdb->prepare($query_get, $identifier_hash, $client_identifier, $user_id));
```

---

```
======================================
Round Summary

Target:          likebtn-like-button
Version:         2.6.60
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 10
Root Cause:      <?php echo ($_GET['page'] == 'likebtn_buttons' ?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
