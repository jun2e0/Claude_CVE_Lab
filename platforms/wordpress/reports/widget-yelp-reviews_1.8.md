# Vulnerability Scan Report — `widget-yelp-reviews` v1.8

- Generated: 2026-08-03 07:50:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d9c66fb36bcdcfc1c2a91a3c62b29b843bd752ae848ae6ca407dc731677f5565`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `yrw-setting.php:108` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/yrw-setting.php
+++ b/yrw-setting.php
@@ -108 +108 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('yrw_active', ($_GET['yrw_active'] == '1' ? '1' : '0'));
```

### 🔵 OPTIONS_WRITE — `yrw.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/yrw.php
+++ b/yrw.php
@@ -254 +254 @@
+                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                         update_option('yrw_api_key', trim(sanitize_text_field($_POST['app_key'])));
```

---

```
======================================
Round Summary

Target:          widget-yelp-reviews
Version:         1.8
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option('yrw_active', ($_GET['yrw_active'] == '1' ? '1' : '0'));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
