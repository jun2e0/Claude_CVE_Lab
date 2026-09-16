# Vulnerability Scan Report — `display-html-sitemap` v1.2.2

- Generated: 2026-09-16 04:16:45Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2363a615bd2a8b9f237e58d30f13faf4bd8a795589430e48b97e847e770cc64d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `display-html-sitemap.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/display-html-sitemap.php
+++ b/display-html-sitemap.php
@@ -188 +188 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'dhswp_sortorder', sanitize_text_field( wp_unslash( $_POST['dhswp-sortorder'] ?? '' ) ) );
```

### 🔵 OPTIONS_WRITE — `display-html-sitemap.php:189` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/display-html-sitemap.php
+++ b/display-html-sitemap.php
@@ -189 +189 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'dhswp_exclude', sanitize_text_field( wp_unslash( $_POST['dhswp-exclude'] ?? '' ) ) );
```

### 🔵 OPTIONS_WRITE — `display-html-sitemap.php:199` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/display-html-sitemap.php
+++ b/display-html-sitemap.php
@@ -199 +199 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( $active_key, $active );
```

### 🔶 XSS — `templates/settings-html-sitemap.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=dhswp_exclude)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/settings-html-sitemap.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=dhswp_sortorder)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          display-html-sitemap
Version:         1.2.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      update_option( 'dhswp_sortorder', sanitize_text_field( wp_unslash( $_POST['dhswp
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
