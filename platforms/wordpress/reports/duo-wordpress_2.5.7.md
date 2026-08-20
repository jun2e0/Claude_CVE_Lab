# Vulnerability Scan Report — `duo-wordpress` v2.5.7

- Generated: 2026-08-20 23:56:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4e0ac7ac56bbae9efb7442d0580f450b593c863b510fdb9a988748ce2bf3f8df`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `duo_wordpress.php:448` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_site_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -448 +448 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $result = update_site_option('duo_ikey', $ikey);
```

### 🟠 OPTIONS_WRITE — `duo_wordpress.php:453` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_site_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -453 +453 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $result = update_site_option('duo_skey', $skey);
```

### 🟠 OPTIONS_WRITE — `duo_wordpress.php:458` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_site_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -458 +458 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $result = update_site_option('duo_host', $host);
```

### 🟠 OPTIONS_WRITE — `duo_wordpress.php:463` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_site_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -463 +463 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $result = update_site_option('duo_roles', $roles);
```

### 🟠 OPTIONS_WRITE — `duo_wordpress.php:471` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_site_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -471 +471 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $result = update_site_option('duo_xmlrpc', $xmlrpc);
```

### ⚪ XSS — `duo_wordpress.php:302` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -302 +302 @@
+        // FIX: esc_html( $ikey )   /* or esc_attr / wp_kses_post depending on context */
         echo "<input id='duo_ikey' name='duo_ikey' size='40' type='text' value='$ikey' />";
```

### ⚪ XSS — `duo_wordpress.php:307` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -307 +307 @@
+        // FIX: esc_html( $skey )   /* or esc_attr / wp_kses_post depending on context */
         echo "<input id='duo_skey' name='duo_skey' size='40' type='password' value='$skey' autocomplete='off' />";
```

### ⚪ XSS — `duo_wordpress.php:312` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -312 +312 @@
+        // FIX: esc_html( $host )   /* or esc_attr / wp_kses_post depending on context */
         echo "<input id='duo_host' name='duo_host' size='40' type='text' value='$host' />";
```

## Cross-verified false positives

### ⚫ XSS — `duo_wordpress.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/duo_wordpress.php
+++ b/duo_wordpress.php
@@ -132 +132 @@
+                // FIX: esc_html( $_POST['rememberme'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="rememberme" value="<?php echo esc_attr($_POST['rememberme'])?>"/>
```

---

```
======================================
Round Summary

Target:          duo-wordpress
Version:         2.5.7
Finding:         options_write via update_site_option
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      $result = update_site_option('duo_ikey', $ikey);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
