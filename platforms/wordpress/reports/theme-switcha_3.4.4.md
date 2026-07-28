# Vulnerability Scan Report — `theme-switcha` v3.4.4

- Generated: 2026-07-28 08:22:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1745385e22fee12746152ec48d84e04b894ea4fb786cbd0973ef38a1114c24e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `inc/plugin-core.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/plugin-core.php
+++ b/inc/plugin-core.php
@@ -55 +55 @@
+		// FIX: strip CR/LF and sanitize before header( $theme )
 		setcookie('theme_switcha_theme_'. COOKIEHASH, $theme, $expire, COOKIEPATH, $domain, false, true);
```

### 🟠 HEADER_INJECTION — `inc/plugin-core.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/plugin-core.php
+++ b/inc/plugin-core.php
@@ -61 +61 @@
+			// FIX: strip CR/LF and sanitize before header( $passkey )
 			setcookie('theme_switcha_passkey_'. COOKIEHASH, $passkey, $expire, COOKIEPATH, $domain, false, true);
```

---

```
======================================
Round Summary

Target:          theme-switcha
Version:         3.4.4
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      setcookie('theme_switcha_theme_'. COOKIEHASH, $theme, $expire, COOKIEPATH, $doma
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
