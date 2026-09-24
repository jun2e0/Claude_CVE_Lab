# Vulnerability Scan Report — `page-as-subdomain-lite` v2.5.6

- Generated: 2026-09-24 22:24:01Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `64cb8e6ccaef8600a91fc2cf0b919992052ce1d0fdc3d91cd5ff722a345bd55d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 6 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `inc/class.PASFsubpageSubdomain.php:31` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class.PASFsubpageSubdomain.php
+++ b/inc/class.PASFsubpageSubdomain.php
@@ -31 +31 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('pages_subdomain',$spages);
```

### 🔵 OPTIONS_WRITE — `inc/class.PASFsubpageSubdomain.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class.PASFsubpageSubdomain.php
+++ b/inc/class.PASFsubpageSubdomain.php
@@ -33 +33 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $donottrack = isset($_POST['donottrack']) ? update_option('pagessubdomain_donottrack',1) : update_option('pagessubdomain_donottrack',false);
```

### 🔵 OPTIONS_WRITE — `inc/class.PASFsubpageSubdomain.php:36` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class.PASFsubpageSubdomain.php
+++ b/inc/class.PASFsubpageSubdomain.php
@@ -36 +36 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('pagessubdomain_subscribe_newsletter', $subscribe_newsletter);
```

### 🔵 XSS — `inc/class.PASFsubpageSubdomain.php:74` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class.PASFsubpageSubdomain.php
+++ b/inc/class.PASFsubpageSubdomain.php
@@ -74 +74 @@
+                                // FIX: esc_html( $spages[0] )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="no" <?php echo ($spages[0] == 'no' ? 'selected="selected"' : '')?>><?php echo __("SELECT A PAGE",'pageassubdomain') ?></option>
```

### 🔵 XSS — `inc/class.PASFsubpageSubdomain.php:76` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class.PASFsubpageSubdomain.php
+++ b/inc/class.PASFsubpageSubdomain.php
@@ -76 +76 @@
+                                // FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="<?php echo $page->ID ?>" <?php echo ($spages[0] == $page->ID ? 'selected="selected"' : '')?>><?php echo $page->post_title?></option>
```

### 🔵 XSS — `inc/class.PASFsubpageSubdomain.php:84` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class.PASFsubpageSubdomain.php
+++ b/inc/class.PASFsubpageSubdomain.php
@@ -84 +84 @@
+                                    // FIX: esc_html( $spages[0] )   /* or esc_attr / wp_kses_post depending on context */
                                     <a target="_blank" href="<?php echo (is_ssl() ? 'https://' : 'http://') . get_post_field('post_name', $spages[0]) . '.' . parse_url(site_url(), PHP_URL_HOST);?>" style="color: #0ea5e9; text-decoration: none; font-weight: 500;"><?php echo get_post_field('post_name', $spages[0]) . '.' . parse_url(site_url(), PHP_URL_HOST); ?></a>
```

---

```
======================================
Round Summary

Target:          page-as-subdomain-lite
Version:         2.5.6
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      update_option('pages_subdomain',$spages);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
