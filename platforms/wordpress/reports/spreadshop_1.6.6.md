# Vulnerability Scan Report — `spreadshop` v1.6.6

- Generated: 2026-08-18 00:24:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `67007731daba674a25c9d2f4788d3a2837fe09e2a5391cedd22b6aa451c2b10c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-advanced.php:175` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -175 +175 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopSlug', $slug);
```

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-advanced.php:176` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -176 +176 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopToken', $startToken);
```

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-advanced.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -177 +177 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopOptimizeUrl', $optimizeUrl);
```

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-advanced.php:178` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -178 +178 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopMetadata', $metaData);
```

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-advanced.php:179` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -179 +179 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopSwipeMenu', $swipeMenu);
```

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-advanced.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -180 +180 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopLoadFonts', $loadFonts);
```

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-connect.php:272` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-connect.php
+++ b/admin/spreadshop-admin-connect.php
@@ -272 +272 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopID', $shopId);
```

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-connect.php:273` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-connect.php
+++ b/admin/spreadshop-admin-connect.php
@@ -273 +273 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopPlatform', $platform);
```

### 🟠 OPTIONS_WRITE — `admin/spreadshop-admin-connect.php:274` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-connect.php
+++ b/admin/spreadshop-admin-connect.php
@@ -274 +274 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spreadshopLocale', $locale);
```

### ⚪ XSS — `admin/spreadshop-admin-advanced.php:79` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -79 +79 @@
+                                    // FIX: esc_html( $metaData )   /* or esc_attr / wp_kses_post depending on context */
                                     <?= checked($metaData == 1); ?>
```

### ⚪ XSS — `admin/spreadshop-admin-advanced.php:96` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -96 +96 @@
+                                    // FIX: esc_html( $loadFonts )   /* or esc_attr / wp_kses_post depending on context */
                                     <?= checked($loadFonts == 1); ?>
```

### ⚪ XSS — `admin/spreadshop-admin-advanced.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -113 +113 @@
+                                    // FIX: esc_html( $swipeMenu )   /* or esc_attr / wp_kses_post depending on context */
                                     <?= checked($swipeMenu == 1); ?>
```

### ⚪ XSS — `admin/spreadshop-admin-advanced.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -151 +151 @@
+                                    // FIX: esc_html( $optimizeUrl )   /* or esc_attr / wp_kses_post depending on context */
                                     <?= checked($optimizeUrl == 1); ?>
```

## Cross-verified false positives

### ⚫ SSRF — `admin/spreadshop-admin-connect.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $shopIdOrName)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-connect.php
+++ b/admin/spreadshop-admin-connect.php
@@ -282 +282 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_get('https://' . $shopIdOrName . '.myspreadshop.' . $tld . '/' . $shopIdOrName . '/shopData/core?agent=spreadshopWpPluginSignup');
```

### ⚫ XSS — `admin/spreadshop-admin-advanced.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-advanced.php
+++ b/admin/spreadshop-admin-advanced.php
@@ -140 +140 @@
+                                   // FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?= esc_attr($slug); ?>"/>
```

### ⚫ XSS — `admin/spreadshop-admin-connect.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-connect.php
+++ b/admin/spreadshop-admin-connect.php
@@ -164 +164 @@
+                // FIX: esc_html( $platform )   /* or esc_attr / wp_kses_post depending on context */
                 <td><input id="platform" class="regular-text" name="platform" type="text" readonly value="<?= esc_attr($platform) ?>"/></td>
```

### ⚫ XSS — `admin/spreadshop-admin-connect.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-connect.php
+++ b/admin/spreadshop-admin-connect.php
@@ -214 +214 @@
+                    // FIX: esc_html( $platform )   /* or esc_attr / wp_kses_post depending on context */
                     <td><input id="platform" class="regular-text" name="platform" type="text" readonly value="<?= esc_attr($platform) ?>"/></td>
```

### ⚫ XSS — `admin/spreadshop-admin-connect.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-connect.php
+++ b/admin/spreadshop-admin-connect.php
@@ -218 +218 @@
+                    // FIX: esc_html( $shopId )   /* or esc_attr / wp_kses_post depending on context */
                     <td><input id="shopId" class="regular-text" name="shopId" type="text" readonly value="<?= esc_attr($shopId) ?>"/></td>
```

### ⚫ XSS — `admin/spreadshop-admin-connect.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/spreadshop-admin-connect.php
+++ b/admin/spreadshop-admin-connect.php
@@ -222 +222 @@
+                    // FIX: esc_html( $locale )   /* or esc_attr / wp_kses_post depending on context */
                     <td><input id="locale" class="regular-text" name="locale" type="text" readonly value="<?= esc_attr($locale) ?>"/></td>
```

---

```
======================================
Round Summary

Target:          spreadshop
Version:         1.6.6
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 6
Root Cause:      update_option('spreadshopSlug', $slug);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
