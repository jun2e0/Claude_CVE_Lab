# Vulnerability Scan Report — `any-mobile-theme-switcher` v3.2

- Generated: 2026-08-03 05:01:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ee1a2553a50aa3524246012f55f2ad3d61af2330645d1c0408310240a0b5f4ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `any-mobile-theme-switcher.php:58` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/any-mobile-theme-switcher.php
+++ b/any-mobile-theme-switcher.php
@@ -58 +58 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET[$amts_force_param] )
 			setcookie('am_force_theme_layout', $_GET[$amts_force_param], $time, $url_path);
```

### 🟠 HEADER_INJECTION — `any-mobile-theme-switcher.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/any-mobile-theme-switcher.php
+++ b/any-mobile-theme-switcher.php
@@ -61 +61 @@
-			setcookie('am_force_theme_layout', $_GET[$amts_force_param], $time, $url_path);	
+			// FIX: strip CR/LF and sanitize before header( $_GET[$amts_force_param] )
+			setcookie('am_force_theme_layout', $_GET[$amts_force_param], $time, $url_path);
```

---

```
======================================
Round Summary

Target:          any-mobile-theme-switcher
Version:         3.2
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      setcookie('am_force_theme_layout', $_GET[$amts_force_param], $time, $url_path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
