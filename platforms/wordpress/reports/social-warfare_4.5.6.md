# Vulnerability Scan Report — `social-warfare` v4.5.6

- Generated: 2026-08-06 09:03:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17041993fd4533c1a48eb5c41c83d614e40ce23a9ab28a24047e794c7b631bb1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 4 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `lib/Social_Warfare_Addon.php:330` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/Social_Warfare_Addon.php
+++ b/lib/Social_Warfare_Addon.php
@@ -330 +330 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 SSRF — `lib/Social_Warfare_Addon.php:418` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/Social_Warfare_Addon.php
+++ b/lib/Social_Warfare_Addon.php
@@ -418 +418 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/Social_Warfare_Addon.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:swp_register_plugin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax register_plugin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/Social_Warfare_Addon.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:swp_unregister_plugin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax unregister_plugin() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/utilities/SWP_Notice.php:120` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dismiss`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler dismiss() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/utilities/SWP_Notice.php:119` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/Social_Warfare_Addon.php:393` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler unregister_plugin is [NO-GUARD | CRITICAL] with guard=wp_ajax_swp_unregister_plugin and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          social-warfare
Version:         4.5.6
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
