# Vulnerability Scan Report — `content-aware-sidebars` v3.21.3

- Generated: 2026-07-23 07:43:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c66693a6935a4e1700e6a68d955fa9f264cedb76698f0958c020db62d5e59e19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 RCE — `lib/wp-content-aware-engine/meta.php:195` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/wp-content-aware-engine/meta.php
+++ b/lib/wp-content-aware-engine/meta.php
@@ -195 +195 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                 $value = call_user_func($this->sanitizer, $value);
```

### 🔵 OPEN_REDIRECT — `admin/sidebar-edit.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/sidebar-edit.php
+++ b/admin/sidebar-edit.php
@@ -105 +105 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $post_id, home_url() ) )
                 wp_redirect(get_edit_post_link($post_id, 'url'));
```

### 🔵 HEADER_INJECTION — `admin/sidebar-edit.php:214` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/sidebar-edit.php
+++ b/admin/sidebar-edit.php
@@ -214 +214 @@
+                        // FIX: strip CR/LF and sanitize before header( $post_id )
                         setcookie('wp-saving-post', $post_id . '-saved', time() + DAY_IN_SECONDS, ADMIN_COOKIE_PATH, COOKIE_DOMAIN, is_ssl());
```

## Cross-verified false positives

### ⚫ XSS — `lib/freemius/includes/class-freemius.php:25423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/freemius/includes/class-freemius.php
+++ b/lib/freemius/includes/class-freemius.php
@@ -25423 +25423 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `lib/freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/freemius/templates/contact.php
+++ b/lib/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `admin/sidebar-overview.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/sidebar-overview.php
+++ b/admin/sidebar-overview.php
@@ -127 +127 @@
+        // FIX: esc_html( $_REQUEST['post_status'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="hidden" name="post_status" class="post_status_page" value="' . (!empty($_REQUEST['post_status']) ? esc_attr($_REQUEST['post_status']) : 'all') . '" />';
```

---

```
======================================
Round Summary

Target:          content-aware-sidebars
Version:         3.21.3
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      $value = call_user_func($this->sanitizer, $value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
