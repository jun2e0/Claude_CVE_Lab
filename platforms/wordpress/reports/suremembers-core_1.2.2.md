# Vulnerability Scan Report — `suremembers-core` v1.2.2

- Generated: 2026-07-17 05:17:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60a7d398ab9fada8c1c94d094b93e0c67c64a8a7f2fd7aed54b612c7ee16124f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/rules-engine.php:140` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/rules-engine.php
+++ b/admin/rules-engine.php
@@ -140 +140 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 LFI — `admin/user-access-table.php:102` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/user-access-table.php
+++ b/admin/user-access-table.php
@@ -102 +102 @@
+// FIX: use an allowlist; validate_file($logo) and restrict to a known base dir
 $logo = file_get_contents( $logo_url );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟡 LFI — `admin/user-access.php:538` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/user-access.php
+++ b/admin/user-access.php
@@ -538 +538 @@
+// FIX: use an allowlist; validate_file($logo) and restrict to a known base dir
 $logo = file_get_contents( $logo_url );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟡 SSRF — `inc/login-page.php:335` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/login-page.php
+++ b/inc/login-page.php
@@ -335 +335 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🔵 LFI — `inc/routers/members.php:173` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/routers/members.php
+++ b/inc/routers/members.php
@@ -173 +173 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include       = $request->get_param( 'include' ) ?? '';
```

### 🔵 LFI — `inc/routers/members.php:177` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/routers/members.php
+++ b/inc/routers/members.php
@@ -177 +177 @@
+		// FIX: use an allowlist; validate_file($result) and restrict to a known base dir
 		$result = $admin_menu->get_posts_by_query_data( $search_string, $include, $context );
```

## Cross-verified false positives

### ⚫ LFI — `admin/admin-menu.php:2012` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-menu.php
+++ b/admin/admin-menu.php
@@ -2012 +2012 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include       = ! empty( $_POST['include'] ) ? sanitize_text_field( $_POST['include'] ) : ''; //phpcs:ignore WordPress.Security.NonceVerification.Missing
```

---

```
======================================
Round Summary

Target:          suremembers-core
Version:         1.2.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
