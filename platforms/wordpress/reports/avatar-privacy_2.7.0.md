# Vulnerability Scan Report — `avatar-privacy` v2.7.0

- Generated: 2026-08-19 01:03:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a865cfb5517f83feb71404c661980abb98af43d4cdd7288895d1cce786bc803`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ HEADER_INJECTION — `includes/avatar-privacy/components/class-comments.php:332` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/avatar-privacy/components/class-comments.php
+++ b/includes/avatar-privacy/components/class-comments.php
@@ -332 +332 @@
+		// FIX: strip CR/LF and sanitize before header( $use_gravatar )
 		\setcookie( self::COOKIE_PREFIX . \COOKIEHASH, (string) $use_gravatar, \time() + $comment_cookie_lifetime, \COOKIEPATH, \COOKIE_DOMAIN, $secure );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/avatar-privacy/core/class-user-fields.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          avatar-privacy
Version:         2.7.0
Finding:         header_injection via setcookie
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      \setcookie( self::COOKIE_PREFIX . \COOKIEHASH, (string) $use_gravatar, \time() +
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
