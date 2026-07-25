# Vulnerability Scan Report — `simple-restrict` v1.2.9

- Generated: 2026-07-25 10:04:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `26c9c773818464c500186903ea45be91ed9674df13ef0c7e083b15b028db21dc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `public/class-simple-restrict-public.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/public/class-simple-restrict-public.php
+++ b/public/class-simple-restrict-public.php
@@ -177 +177 @@
+					// FIX: strip CR/LF and sanitize before header( $_SERVER['REQUEST_URI'] )
 					header( 'Location: /wp-login.php?redirect_to=' . $_SERVER['REQUEST_URI'] ); // phpcs:ignore
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `public/class-simple-restrict-public.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/public/class-simple-restrict-public.php
+++ b/public/class-simple-restrict-public.php
@@ -177 +177 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 					header( 'Location: /wp-login.php?redirect_to=' . $_SERVER['REQUEST_URI'] ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          simple-restrict
Version:         1.2.9
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      header( 'Location: /wp-login.php?redirect_to=' . $_SERVER['REQUEST_URI'] ); // p
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
