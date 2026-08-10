# Vulnerability Scan Report — `automatic-translations-for-polylang` v1.5.0

- Generated: 2026-08-10 05:13:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `29c407df53052e9ddac8172752ccbd177ec2968ea3e3ef9a24d94d629a864ae5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/feedback/atfp-users-feedback.php:171` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/feedback/atfp-users-feedback.php
+++ b/admin/feedback/atfp-users-feedback.php
@@ -171 +171 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response          = wp_remote_post(
```

### 🟡 LFI — `automatic-translation-for-polylang.php:479` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/automatic-translation-for-polylang.php
+++ b/automatic-translation-for-polylang.php
@@ -479 +479 @@
+// FIX: use an allowlist; validate_file($file_prefix) and restrict to a known base dir
 require_once ATFP_DIR_PATH . $file_prefix . $current_tab . '.php';
```

### 🔵 OPTIONS_WRITE — `admin/atfp-dashboard/views/settings.php:19` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/atfp-dashboard/views/settings.php
+++ b/admin/atfp-dashboard/views/settings.php
@@ -19 +19 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('atfp_feedback_opt_in', $atfp_feedback_opt_in);
```

### 🔵 OPTIONS_WRITE — `helper/class-atfp-ajax-handler.php:539` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/helper/class-atfp-ajax-handler.php
+++ b/helper/class-atfp-ajax-handler.php
@@ -539 +539 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('atfp_enabled_providers', $enabled_providers);
```

---

```
======================================
Round Summary

Target:          automatic-translations-for-polylang
Version:         1.5.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $response          = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
