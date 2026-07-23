# Vulnerability Scan Report — `fuse-social-floating-sidebar` v5.4.13

- Generated: 2026-07-23 04:12:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3cf077f1047dbe0bc0296aad44664756689801628f2e6ca212ba580253a5a2a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### ⚪ XSS — `inc/extensions/extensions/widget_areas/class.redux_widget_areas.php:163` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/extensions/extensions/widget_areas/class.redux_widget_areas.php
+++ b/inc/extensions/extensions/widget_areas/class.redux_widget_areas.php
@@ -163 +163 @@
+            // FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
             echo $name;
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/fuse_social_sidebar_func.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fuse_social_update_analytics`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler fuse_social_update_analytics() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fuse_social_floating'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/fuse_social_sidebar_func.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fuse_social_update_analytics`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax fuse_social_update_analytics() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ BROKEN_ACCESS_CONTROL — `framework/redux-core/inc/classes/class-redux-admin-notices.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:redux_hide_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `framework/redux-core/inc/classes/class-redux-connection-banner.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:redux_activation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Authenticated ajax admin_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fuse-social-floating-sidebar
Version:         5.4.13
Finding:         xss via echo
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      echo $name;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
