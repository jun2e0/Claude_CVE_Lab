# Vulnerability Scan Report — `greek-multi-tool` v3.4.1

- Generated: 2026-08-19 01:57:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b187d7411ecab2398e97953818fe94b5448cc852f91895016c7105234d55d857`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/functions/greek-excerpts.php:566` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/functions/greek-excerpts.php
+++ b/admin/functions/greek-excerpts.php
@@ -566 +566 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option($field, $value);
```

### 🔵 OPTIONS_WRITE — `admin/partials/settings-page/greek-excerpts-tab.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/settings-page/greek-excerpts-tab.php
+++ b/admin/partials/settings-page/greek-excerpts-tab.php
@@ -24 +24 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('grmlt_enable_excerpts', $enable_excerpts);
```

### 🔵 OPTIONS_WRITE — `public/grmlt-enhanced-search.php:405` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/public/grmlt-enhanced-search.php
+++ b/public/grmlt-enhanced-search.php
@@ -405 +405 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('grmlt_search_post_types', $post_types);
```

---

```
======================================
Round Summary

Target:          greek-multi-tool
Version:         3.4.1
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option($field, $value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
