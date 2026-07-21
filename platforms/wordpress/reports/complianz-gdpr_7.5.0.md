# Vulnerability Scan Report — `complianz-gdpr` v7.5.0

- Generated: 2026-07-17 02:46:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f13ad41be34a6dce36334e8882de3956d6e331bb4c62bb750bd0110e0b43c673`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `upgrade/upgrade-to-pro.php:494` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/upgrade/upgrade-to-pro.php
+++ b/upgrade/upgrade-to-pro.php
@@ -494 +494 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### 🟡 XSS — `upgrade/upgrade-to-pro.php:687` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/upgrade/upgrade-to-pro.php
+++ b/upgrade/upgrade-to-pro.php
@@ -687 +687 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### 🟡 SSRF — `websitescan/class-wsc-auth.php:224` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/websitescan/class-wsc-auth.php
+++ b/websitescan/class-wsc-auth.php
@@ -224 +224 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### 🔵 LFI — `settings/settings.php:421` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/settings.php
+++ b/settings/settings.php
@@ -421 +421 @@
+	// FIX: use an allowlist; validate_file($requestData) and restrict to a known base dir
 	$requestData = json_decode(file_get_contents('php://input'), true);
```

### ⚪ LFI — `integrations/plugins/amp.php:190` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/integrations/plugins/amp.php
+++ b/integrations/plugins/amp.php
@@ -190 +190 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				= file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          complianz-gdpr
Version:         7.5.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo $response;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
