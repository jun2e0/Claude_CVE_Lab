# Vulnerability Scan Report — `force-reinstall` v1.1.11

- Generated: 2026-08-10 04:17:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `34315d4d086fcdbdb0b9dc8ee235305cd2a0bed9fa4d0bbe5ae571e151eb5060`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `src/Helpers/Logger.php:169` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/Helpers/Logger.php
+++ b/src/Helpers/Logger.php
@@ -169 +169 @@
+            // FIX: strip CR/LF and sanitize before header( $cookie_name )
             setcookie($cookie_name, $unique_id, time() + MONTH_IN_SECONDS, "/", $domain, true, true);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/Controller/Admin.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Controller/Admin.php
+++ b/src/Controller/Admin.php
@@ -160 +160 @@
+                        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
                         wp_redirect(remove_query_arg(array("action", Functions::get_plugin_slug("-nonce"), Functions::get_plugin_slug(), Functions::get_plugin_slug("-target")), $_SERVER['REQUEST_URI']));
```

---

```
======================================
Round Summary

Target:          force-reinstall
Version:         1.1.11
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      setcookie($cookie_name, $unique_id, time() + MONTH_IN_SECONDS, "/", $domain, tru
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
