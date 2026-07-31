# Vulnerability Scan Report — `extendify` v3.1.3

- Generated: 2026-07-31 06:47:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c9a211b307a6c880cc3003d05e2a5f5691e83ef9f3a4ff26ce37cd6343980272`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 13 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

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

### 🟠 OPTIONS_WRITE — `app/Agent/Controllers/WPController.php:805` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Agent/Controllers/WPController.php
+++ b/app/Agent/Controllers/WPController.php
@@ -805 +805 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option('extendify_' . $key, $sanitized);
```

### 🟠 OPTIONS_WRITE — `app/AutoLaunch/Controllers/WPController.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/AutoLaunch/Controllers/WPController.php
+++ b/app/AutoLaunch/Controllers/WPController.php
@@ -32 +32 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option($params['option'], Sanitizer::sanitizeUnknown($params['value']));
```

### 🟠 OPTIONS_WRITE — `app/AutoLaunch/Controllers/WPController.php:51` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/AutoLaunch/Controllers/WPController.php
+++ b/app/AutoLaunch/Controllers/WPController.php
@@ -51 +51 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option('extendify_' . $key, Sanitizer::sanitizeBlocks($params['value']));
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

### 🟠 OPTIONS_WRITE — `app/Launch/Controllers/WPController.php:30` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Launch/Controllers/WPController.php
+++ b/app/Launch/Controllers/WPController.php
@@ -30 +30 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option($params['option'], Sanitizer::sanitizeUnknown($params['value']));
```

### 🟠 OPTIONS_WRITE — `app/Launch/Controllers/WPController.php:49` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Launch/Controllers/WPController.php
+++ b/app/Launch/Controllers/WPController.php
@@ -49 +49 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option('extendify_' . $key, Sanitizer::sanitizeBlocks($params['value']));
```

### 🟠 OPTIONS_WRITE — `app/Library/Controllers/SiteController.php:58` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Library/Controllers/SiteController.php
+++ b/app/Library/Controllers/SiteController.php
@@ -58 +58 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option('extendify_' . $key, Sanitizer::sanitizeUnknown($value));
```

### 🟠 OPTIONS_WRITE — `app/PageCreator/Controllers/SiteController.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/PageCreator/Controllers/SiteController.php
+++ b/app/PageCreator/Controllers/SiteController.php
@@ -53 +53 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option('extendify_' . $key, Sanitizer::sanitizeUnknown($value));
```

### 🟠 OPTIONS_WRITE — `app/QuickEdit/Controllers/SiteIdentityController.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/QuickEdit/Controllers/SiteIdentityController.php
+++ b/app/QuickEdit/Controllers/SiteIdentityController.php
@@ -62 +62 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('blogname', sanitize_text_field($params['title']));
```

### 🟠 OPTIONS_WRITE — `app/QuickEdit/Controllers/SiteIdentityController.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/QuickEdit/Controllers/SiteIdentityController.php
+++ b/app/QuickEdit/Controllers/SiteIdentityController.php
@@ -65 +65 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('blogdescription', sanitize_text_field($params['tagline']));
```

### 🟠 OPTIONS_WRITE — `app/Shared/Controllers/SiteImagesController.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Shared/Controllers/SiteImagesController.php
+++ b/app/Shared/Controllers/SiteImagesController.php
@@ -50 +50 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option('extendify_site_images', Sanitizer::sanitizeArray($siteImages));
```

### 🟠 OPTIONS_WRITE — `app/Shared/Controllers/SiteProfileController.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Shared/Controllers/SiteProfileController.php
+++ b/app/Shared/Controllers/SiteProfileController.php
@@ -28 +28 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option('extendify_site_profile', Sanitizer::sanitizeUnknown($value));
```

### ⚪ OPTIONS_WRITE — `app/Shared/Controllers/SiteImagesController.php:96` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Shared/Controllers/SiteImagesController.php
+++ b/app/Shared/Controllers/SiteImagesController.php
@@ -96 +96 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option('extendify_site_images', Sanitizer::sanitizeArray($siteImages));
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
Candidates:      16  FalsePositives(x-verified): 0
Root Cause:      'include' => $request->get_param('only') ? explode(',', $request->get_param('onl
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
