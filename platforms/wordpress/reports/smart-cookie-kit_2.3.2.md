# Vulnerability Scan Report — `smart-cookie-kit` v2.3.2

- Generated: 2026-08-20 05:39:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bbfaf3b1c03e698cc3bf20ddf252014df97804124f701ddb6303991a10eb449f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `plugin_admin.php:300` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/plugin_admin.php
+++ b/plugin_admin.php
@@ -300 +300 @@
+        // FIX: esc_html( $tab_id )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=nmod_sck_opts&tab=<?php echo $tab_id ?>" class="nav-tab <?php echo $active_tab == $tab_id ? 'nav-tab-active' : ''; ?>"><?php echo $tab['name'] ?></a>
```

### 🟠 LFI — `plugin_admin.php:342` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/plugin_admin.php
+++ b/plugin_admin.php
@@ -342 +342 @@
+      // FIX: use an allowlist; validate_file($active_tab) and restrict to a known base dir
       include 'plugin_admin_' . $active_tab . '.php';
```

### ⚪ XSS — `plugin_admin.php:1474` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugin_admin.php
+++ b/plugin_admin.php
@@ -1474 +1474 @@
+            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
             \printf( '<input type="text" name="%1$s" class="%1$s large-text" value="%2$s" />', $field[ 'name' ], \array_key_exists( $field[ 'name' ], $values ) ? $values[ $field[ 'name' ] ] : '' );
```

### ⚪ XSS — `plugin_admin.php:1495` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugin_admin.php
+++ b/plugin_admin.php
@@ -1495 +1495 @@
+            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
             \printf( '<select name="%1$s" class="%1$s">', $field[ 'name' ] );
```

### ⚪ XSS — `plugin_admin.php:1497` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugin_admin.php
+++ b/plugin_admin.php
@@ -1497 +1497 @@
-              \printf( '<option value="%1$s"%2$s>%3$s</option>', $key, ( $selected == $key ? ' selected="selected"' : '' ), $value );              
+              // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
+              \printf( '<option value="%1$s"%2$s>%3$s</option>', $key, ( $selected == $key ? ' selected="selected"' : '' ), $value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin_admin.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nmod_sck_privacy_updated`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler save_server_log() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin_admin.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nmod_sck_privacy_updated`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_server_log() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin_admin.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nmod_sck_create_content_post`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create_content_post() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `plugin.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugin.php
+++ b/plugin.php
@@ -42 +42 @@
+          // FIX: esc_html( $_GET[ $async_name ] )   /* or esc_attr / wp_kses_post depending on context */
           echo '<br>'.$_GET[ $async_name ] . '=' . $async_value;
```

### ⚫ LFI — `plugin_admin.php:1234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugin_admin.php
+++ b/plugin_admin.php
@@ -1234 +1234 @@
+    // FIX: use an allowlist; validate_file($log_file) and restrict to a known base dir
     $log_file = \fopen( \sprintf( '%1$slogs/Cookie_UserSettings_Log_%2$s.txt', plugin_dir_path( __FILE__ ), \date( 'Ym' ) ), 'a' );
```

---

```
======================================
Round Summary

Target:          smart-cookie-kit
Version:         2.3.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      <a href="?page=nmod_sck_opts&tab=<?php echo $tab_id ?>" class="nav-tab <?php ech
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
