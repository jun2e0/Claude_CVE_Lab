# Vulnerability Scan Report — `favorites` v2.3.7

- Generated: 2026-07-24 01:56:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c71a1df05917eca5348ca0c46d94334bf76e3c90eb0cf5ecb9ceca174e8fd55`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `app/Listeners/CookieConsent.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/app/Listeners/CookieConsent.php
+++ b/app/Listeners/CookieConsent.php
@@ -45 +45 @@
+		// FIX: strip CR/LF and sanitize before header( $cookie )
 		setcookie( 'simplefavorites', json_encode( $cookie ), time() + apply_filters( 'simplefavorites_cookie_expiration_interval', 31556926 ), '/' );
```

### ⚪ HEADER_INJECTION — `app/Listeners/CookieConsent.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Listeners/CookieConsent.php
+++ b/app/Listeners/CookieConsent.php
@@ -52 +52 @@
+		// FIX: strip CR/LF and sanitize before header( $cookie )
 		setcookie( 'simplefavorites', json_encode( $cookie ), time() + apply_filters( 'simplefavorites_cookie_expiration_interval', 31556926 ), '/' );
```

---

```
======================================
Round Summary

Target:          favorites
Version:         2.3.7
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      setcookie( 'simplefavorites', json_encode( $cookie ), time() + apply_filters( 's
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
