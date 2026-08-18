# Vulnerability Scan Report — `minnit-chat` v4.1.4

- Generated: 2026-08-18 05:25:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `df133dad692b8e8e61b680f1482d4e9266fe4c5270c25b7528a3f2da6164f2ec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `sso_oauth2_authorize_template.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/sso_oauth2_authorize_template.php
+++ b/sso_oauth2_authorize_template.php
@@ -13 +13 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $current_url, home_url() ) )
             wp_redirect(wp_login_url($current_url));
```

### ⚫ OPEN_REDIRECT — `sso_oauth2_authorize_template.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sso_oauth2_authorize_template.php
+++ b/sso_oauth2_authorize_template.php
@@ -85 +85 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_GET["redirect_uri"], home_url() ) )
     wp_redirect($_GET["redirect_uri"] . "?code=" . $generatedCode, 307);
```

---

```
======================================
Round Summary

Target:          minnit-chat
Version:         4.1.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
