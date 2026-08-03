# Vulnerability Scan Report — `website-article-monetization-by-magenet` v1.0.12

- Generated: 2026-08-03 03:02:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6eaeecdae07315ff7d5155f6df1ee7ea1af255997420b7b8dae8f9b59ef82517`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/article-backlinks-admin.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/article-backlinks-admin.php
+++ b/admin/article-backlinks-admin.php
@@ -120 +120 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'abp_author_id', (int) $_POST['abp_author_id'] );
```

### 🔵 OPTIONS_WRITE — `admin/article-backlinks-admin.php:123` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/article-backlinks-admin.php
+++ b/admin/article-backlinks-admin.php
@@ -123 +123 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'abp_categories', $post_category );
```

---

```
======================================
Round Summary

Target:          website-article-monetization-by-magenet
Version:         1.0.12
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( 'abp_author_id', (int) $_POST['abp_author_id'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
