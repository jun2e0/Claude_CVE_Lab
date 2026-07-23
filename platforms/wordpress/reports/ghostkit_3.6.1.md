# Vulnerability Scan Report — `ghostkit` v3.6.1

- Generated: 2026-07-23 13:36:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ad8952a2fe41e500bafb3bcd64cdf651e02e8f40b5d4bb42de3e9ea47cd1317a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 LFI — `classes/class-rest.php:1734` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/class-rest.php
+++ b/classes/class-rest.php
@@ -1734 +1734 @@
+// FIX: use an allowlist; validate_file($template_content_file) and restrict to a known base dir
 include $template_content_file;
```

## Cross-verified false positives

### ⚫ SSRF — `classes/class-rest.php:645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/class-rest.php
+++ b/classes/class-rest.php
@@ -645 +645 @@
+			// FIX: wp_http_validate_url( $feed ) + host allowlist before the request
 			$feed = wp_remote_get( 'https://api.instagram.com/v1/users/self/media/recent/?access_token=' . $access_token . '&count=' . $count );
```

### ⚫ SSRF — `classes/class-rest.php:699` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/class-rest.php
+++ b/classes/class-rest.php
@@ -699 +699 @@
+			// FIX: wp_http_validate_url( $profile ) + host allowlist before the request
 			$profile = wp_remote_get( 'https://api.instagram.com/v1/users/self/?access_token=' . $access_token );
```

### ⚫ OPEN_REDIRECT — `settings/index.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/settings/index.php
+++ b/settings/index.php
@@ -122 +122 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $medium, home_url() ) )
             wp_redirect( ghostkit()->go_pro_link() . '?utm_source=plugin&utm_medium=' . esc_attr( $medium ) . '&utm_campaign=go_pro&utm_content=' . GHOSTKIT_VERSION );
```

---

```
======================================
Round Summary

Target:          ghostkit
Version:         3.6.1
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      include $template_content_file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
