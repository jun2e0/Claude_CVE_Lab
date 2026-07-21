# Vulnerability Scan Report — `cm-map-locations` v2.1.8

- Generated: 2026-07-17 17:45:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eb891d3cde3179105185a618cdce6e3a8f7cda9d66375b0a10db7c5425f8e30a`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `controller/RouteController.php:296` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/controller/RouteController.php
+++ b/controller/RouteController.php
@@ -296 +296 @@
+			// FIX: esc_html( $params )   /* or esc_attr / wp_kses_post depending on context */
 			echo MapShortcode::shortcode($params);
```

### 🟡 XSS — `package/cminds-free.php:3136` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -3136 +3136 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 Web Server Info:          <?php echo $_SERVER['SERVER_SOFTWARE'] . "\n"; ?>
```

### 🔵 XSS — `package/cminds-free.php:3262` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -3262 +3262 @@
+            // FIX: esc_html( $_POST['cminds-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
             echo wp_strip_all_tags($_POST['cminds-sysinfo']);
```

### ⚪ OPEN_REDIRECT — `controller/DashboardController.php:227` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controller/DashboardController.php
+++ b/controller/DashboardController.php
@@ -227 +227 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $route, home_url() ) )
 			wp_redirect(add_query_arg('msg', 'location_save_success', $route->getUserEditUrl()));
```

### ⚪ OPEN_REDIRECT — `package/cminds-free.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -129 +129 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                     wp_redirect($url);
```

## Cross-verified false positives

### ⚫ XSS — `view/backend/settings/settings.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/backend/settings/settings.php
+++ b/view/backend/settings/settings.php
@@ -11 +11 @@
+	// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 	printf('<div id="message" class="%s"><p>%s</p></div>', ($_GET['status'] == 'ok' ? 'updated' : 'error'), esc_html($_GET['msg']));
```

---

```
======================================
Round Summary

Target:          cm-map-locations
Version:         2.1.8
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo MapShortcode::shortcode($params);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
