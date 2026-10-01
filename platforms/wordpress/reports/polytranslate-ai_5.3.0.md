# Vulnerability Scan Report — `polytranslate-ai` v5.3.0

- Generated: 2026-10-01 22:42:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1a66eeb6e63fd239fd5433b747551bc1c8d427c81e89e500ac539d1812845cda`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/polylang-register-strings.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:heartbeat`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'heartbeat' -> __return_false() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/api-test-handler.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/api-test-handler.php
+++ b/includes/api-test-handler.php
@@ -35 +35 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://openrouter.ai/api/v1/models', [
```

### ⚫ SSRF — `includes/api-test-handler.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/api-test-handler.php
+++ b/includes/api-test-handler.php
@@ -44 +44 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://api.openai.com/v1/models', [
```

### ⚫ SSRF — `includes/api-test-handler.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/api-test-handler.php
+++ b/includes/api-test-handler.php
@@ -58 +58 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($deeplUrl, [
```

### ⚫ SSRF — `includes/api-test-handler.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/api-test-handler.php
+++ b/includes/api-test-handler.php
@@ -68 +68 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://translation.googleapis.com/language/translate/v2?key=' . urlencode($api_key), [
```

### ⚫ DESERIALIZE — `includes/translation-handler.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/translation-handler.php
+++ b/includes/translation-handler.php
@@ -133 +133 @@
+// FIX: json_decode($newPostId) OR unserialize($newPostId, ['allowed_classes' => false])
 add_post_meta( $newPostId, $key, maybe_unserialize( $value ) );
```

### ⚫ DESERIALIZE — `includes/translation-handler.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/translation-handler.php
+++ b/includes/translation-handler.php
@@ -240 +240 @@
+// FIX: json_decode($newTermId) OR unserialize($newTermId, ['allowed_classes' => false])
 add_term_meta( $newTermId, $key, maybe_unserialize( $value ) );
```

---

```
======================================
Round Summary

Target:          polytranslate-ai
Version:         5.3.0
Finding:         broken_access_control via unauth-ajax:heartbeat
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 6
Root Cause:      heartbeat -> __return_false()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
