# Vulnerability Scan Report — `extendify` v3.1.3

- Generated: 2026-07-23 01:36:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c9a211b307a6c880cc3003d05e2a5f5691e83ef9f3a4ff26ce37cd6343980272`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `app/Agent/Controllers/SiteNavigationController.php:46` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/app/Agent/Controllers/SiteNavigationController.php
+++ b/app/Agent/Controllers/SiteNavigationController.php
@@ -46 +46 @@
+            // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
             'include' => $request->get_param('only') ? explode(',', $request->get_param('only')) : []
```

### 🟠 SSRF — `app/HelpCenter/Controllers/SupportArticlesController.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/HelpCenter/Controllers/SupportArticlesController.php
+++ b/app/HelpCenter/Controllers/SupportArticlesController.php
@@ -100 +100 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = \wp_remote_head($url);
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shared/Admin.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:search-install-plugins`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax recordPluginsSearchTerms() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shared/Admin.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:query-themes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax recordThemesSearchTerms() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          extendify
Version:         3.1.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      'include' => $request->get_param('only') ? explode(',', $request->get_param('onl
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
