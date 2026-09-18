# Vulnerability Scan Report — `onwebchat` v3.10.0

- Generated: 2026-09-18 06:15:09Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1bfbb10fe703e41e0d12d780a9b5fb8fe1de678b946c814dbca2272747a63c10`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🧭 sweep_review | 1 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/tabs/chat.php:149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/chat.php
+++ b/admin/tabs/chat.php
@@ -149 +149 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('onwebchat_plugin_option_logged_only', $loggedOnly);
```

### 🔵 OPTIONS_WRITE — `admin/tabs/woocommerce.php:1277` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/woocommerce.php
+++ b/admin/tabs/woocommerce.php
@@ -1277 +1277 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('onwebchat_wc_sync_enabled', $sync_enabled);
```

### 🔵 OPTIONS_WRITE — `includes/woocommerce-orders.php:400` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-orders.php
+++ b/includes/woocommerce-orders.php
@@ -400 +400 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('onwebchat_wc_order_lookup_enabled', $enabled);
```

### 🔵 OPTIONS_WRITE — `includes/woocommerce-sync.php:2147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-sync.php
+++ b/includes/woocommerce-sync.php
@@ -2147 +2147 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('onwebchat_wc_sync_enabled', $sync_enabled);
```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\woocommerce-orders.php:110` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST onwebchat/v1 /order-lookup -> handle_order_lookup`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST onwebchat/v1 /order-lookup reaches handle_order_lookup() with NO authorization guard, and that path touches verify_request() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/tabs/general.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/general.php
+++ b/admin/tabs/general.php
@@ -193 +193 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(ONWEBCHAT_SERVER_URL, array(
```

---

```
======================================
Round Summary

Target:          onwebchat
Version:         3.10.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      update_option('onwebchat_plugin_option_logged_only', $loggedOnly);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
