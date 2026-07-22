# Vulnerability Scan Report — `qode-quick-view-for-woocommerce` v1.1.2

- Generated: 2026-07-22 08:53:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a185129709ca54245d966a19317844c81b2c8c29e67cdaa43f9832a3b04eee8c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/admin/inc/admin-notice/class-qode-quick-view-for-woocommerce-admin-notice.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/inc/admin-notice/class-qode-quick-view-for-woocommerce-admin-notice.php
+++ b/inc/admin/inc/admin-notice/class-qode-quick-view-for-woocommerce-admin-notice.php
@@ -86 +86 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 LFI — `inc/admin/helpers/helper.php:75` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $slug)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/admin/helpers/helper.php
+++ b/inc/admin/helpers/helper.php
@@ -75 +75 @@
+// FIX: use an allowlist; validate_file($temp) and restrict to a known base dir
 include qode_quick_view_for_woocommerce_framework_get_template_with_slug( $temp, $slug );
```

### 🟢 RCE — `inc/admin/helpers/helper.php:788` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/admin/helpers/helper.php
+++ b/inc/admin/helpers/helper.php
@@ -788 +788 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $callback, $value );
```

---

```
======================================
Round Summary

Target:          qode-quick-view-for-woocommerce
Version:         1.1.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
