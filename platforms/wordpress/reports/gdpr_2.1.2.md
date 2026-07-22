# Vulnerability Scan Report — `gdpr` v2.1.2

- Generated: 2026-07-22 09:37:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2d352f9bc10116626ba0b7e6c5bba28f25cd6fc2bf622c6fc0782cafe245c41d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `admin/class-gdpr-admin.php:467` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-admin.php
+++ b/admin/class-gdpr-admin.php
@@ -467 +467 @@
+// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 echo '<pre>' . esc_html( print_r( maybe_unserialize( $value ), true ) ) . '</pre><br />';
```

### 🟡 SSRF — `public/class-gdpr-requests-public.php:113` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-gdpr-requests-public.php
+++ b/public/class-gdpr-requests-public.php
@@ -113 +113 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### ⚪ HEADER_INJECTION — `public/class-gdpr-public.php:374` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-gdpr-public.php
+++ b/public/class-gdpr-public.php
@@ -374 +374 @@
+				// FIX: strip CR/LF and sanitize before header( $user_consents )
 				setcookie( 'gdpr[consent_types]', wp_json_encode( $user_consents ), time() + YEAR_IN_SECONDS, '/' );
```

### ⚪ HEADER_INJECTION — `public/class-gdpr-public.php:389` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-gdpr-public.php
+++ b/public/class-gdpr-public.php
@@ -389 +389 @@
+					// FIX: strip CR/LF and sanitize before header( $user_consents )
 					setcookie( 'gdpr[consent_types]', wp_json_encode( $user_consents ), time() + YEAR_IN_SECONDS, '/' );
```

---

```
======================================
Round Summary

Target:          gdpr
Version:         2.1.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo '<pre>' . esc_html( print_r( maybe_unserialize( $value ), true ) ) . '</pre
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
