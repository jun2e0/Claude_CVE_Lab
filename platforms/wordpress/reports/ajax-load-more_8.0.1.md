# Vulnerability Scan Report — `ajax-load-more` v8.0.1

- Generated: 2026-07-23 04:34:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d24aeab9e9ae77687b0862d4746768b76d0bae3b967d2a7bd4e8f18276614ad1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `admin/classes/nag.php:57` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/nag.php
+++ b/admin/classes/nag.php
@@ -57 +57 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 				wp_redirect( $redirect_url );
```

### 🟣 BROKEN_ACCESS_CONTROL — `ajax-load-more.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:alm_get_posts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler alm_query_posts() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/views/templates.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/templates.php
+++ b/admin/views/templates.php
@@ -19 +19 @@
+						// FIX: esc_html( $alm_theme_repeaters )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<a href="?page=ajax-load-more-repeaters" class="' . ( ! $alm_theme_repeaters ? 'active' : '' ) . '">' . esc_html__( 'Repeater Templates', 'ajax-load-more' ) . '</a>';
```

### ⚫ XSS — `admin/views/templates.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/templates.php
+++ b/admin/views/templates.php
@@ -24 +24 @@
+					// FIX: esc_html( $alm_theme_repeaters )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a href="?page=ajax-load-more-repeaters&theme-templates" class="' . ( $alm_theme_repeaters ? 'active' : '' ) . '">' . esc_html__( 'Theme Templates', 'ajax-load-more' ) . '</a>';
```

---

```
======================================
Round Summary

Target:          ajax-load-more
Version:         8.0.1
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      wp_redirect( $redirect_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
