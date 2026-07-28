# Vulnerability Scan Report — `quadmenu` v3.3.6

- Generated: 2026-07-28 04:24:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6c4f64e354a77da310130ac8dce61ddebef1a52daaa72c6c5c3ee65b6483457d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `lib/class-themes.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:quadmenu_add_theme`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_theme_create() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/class-themes.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:quadmenu_delete_theme`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_theme_delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/backend/class-ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:quadmenu_update_nav_menu_item`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_update_nav_menu_item_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/backend/class-ajax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:quadmenu_save_nav_menu_item_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_nav_menu_item_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `redux/ReduxCore/inc/class.redux_functions.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/redux/ReduxCore/inc/class.redux_functions.php
+++ b/redux/ReduxCore/inc/class.redux_functions.php
@@ -195 +195 @@
+				// FIX: strip CR/LF and sanitize before header( $ver )
 				setcookie( 'redux_update_check', $ver, time() + 3600, '/' );
```

### ⚫ SSRF — `redux/ReduxCore/inc/class.p.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/redux/ReduxCore/inc/class.p.php
+++ b/redux/ReduxCore/inc/class.p.php
@@ -224 +224 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request(
```

### ⚫ XSS — `redux/ReduxCore/inc/class.p.php:252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/redux/ReduxCore/inc/class.p.php
+++ b/redux/ReduxCore/inc/class.p.php
@@ -252 +252 @@
+// FIX: esc_html( $contents )   /* or esc_attr / wp_kses_post depending on context */
 print str_replace( 'ads.redux.io', 'look.redux.io', $contents );
```

### ⚫ SSRF — `redux/ReduxCore/inc/class.redux_helpers.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/redux/ReduxCore/inc/class.redux_helpers.php
+++ b/redux/ReduxCore/inc/class.redux_helpers.php
@@ -225 +225 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_post(
```

### ⚫ HEADER_INJECTION — `redux/ReduxCore/inc/class.p.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. 2 engines agree input reaches header, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/redux/ReduxCore/inc/class.p.php
+++ b/redux/ReduxCore/inc/class.p.php
@@ -280 +280 @@
+			// FIX: strip CR/LF and sanitize before header( $is_xhr )
 			header( 'Content-type: application/' . ( $is_xhr ? 'json' : 'x-javascript' ) );
```

### ⚫ XSS — `redux/ReduxCore/inc/class.p.php:288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. 3 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/redux/ReduxCore/inc/class.p.php
+++ b/redux/ReduxCore/inc/class.p.php
@@ -288 +288 @@
+			// FIX: esc_html( $jsonp_callback )   /* or esc_attr / wp_kses_post depending on context */
 			print $jsonp_callback ? "$jsonp_callback($json)" : $json;
```

### ⚫ RCE — `redux/ReduxCore/framework.php:1121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/redux/ReduxCore/framework.php
+++ b/redux/ReduxCore/framework.php
@@ -1121 +1121 @@
+						// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 						$data = call_user_func( $args[0] );
```

### ⚫ XSS — `lib/panel/pages/parts/header.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/panel/pages/parts/header.php
+++ b/lib/panel/pages/parts/header.php
@@ -49 +49 @@
+			// FIX: esc_html( $tab[2] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo admin_url( 'admin.php?page=' . esc_attr( $tab[2] ) ); ?>" class="nav-tab<?php echo ( isset( $_GET['page'] ) && $_GET['page'] == $tab[2] ) ? ' nav-tab-active' : ''; ?>"><?php echo wp_kses_post( $tab[0] ); ?></a>
```

### ⚫ XSS — `redux/ReduxCore/inc/class.redux_admin_notices.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/redux/ReduxCore/inc/class.redux_admin_notices.php
+++ b/redux/ReduxCore/inc/class.redux_admin_notices.php
@@ -114 +114 @@
+									// FIX: esc_html( $add_style )   /* or esc_attr / wp_kses_post depending on context */
 									echo '<div ' . $add_style . ' class="' . esc_attr( $notice['type'] ) . ' notice is-dismissable"><p>' . wp_kses_post( $notice['msg'] ) . '&nbsp;&nbsp;<a href="?dismiss=true&amp;id=' . esc_attr( $notice['id'] ) . $pageName . $curTab . '">' . esc_html__( 'Dismiss', 'redux-framework' ) . '</a>.</p></div>';
```

### ⚫ BROKEN_ACCESS_CONTROL — `redux/ReduxCore/inc/tracking.php:517` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:redux_allow_tracking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Authenticated ajax redux_allow_tracking_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `redux/ReduxCore/inc/welcome/welcome.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:redux_support_hash`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Authenticated ajax support_hash() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          quadmenu
Version:         3.3.6
Finding:         broken_access_control via authed-ajax:quadmenu_add_theme
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 11
Root Cause:      wp_ajax_quadmenu_add_theme -> ajax_theme_create()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
