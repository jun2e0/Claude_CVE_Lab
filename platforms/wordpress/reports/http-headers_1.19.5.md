# Vulnerability Scan Report — `http-headers` v1.19.5

- Generated: 2026-07-30 01:34:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6bc503d3c052357a9404d3ce6992c9f0209d9b4e6d49ff3946476e2440cd829d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `http-headers.php:633` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/http-headers.php
+++ b/http-headers.php
@@ -633 +633 @@
+                    // FIX: strip CR/LF and sanitize before header( $key )
                     header(sprintf("%s: %s", $key, sanitize_text_field(wp_unslash($_SERVER['HTTP_ORIGIN']))));
```

### ⚫ XSS — `views/advanced.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/advanced.php
+++ b/views/advanced.php
@@ -40 +40 @@
+                        // FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
                         <td><?php echo esc_html(getenv('SERVER_SOFTWARE')); ?></td>
```

### ⚫ XSS — `views/includes/breadcrumbs.inc.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/includes/breadcrumbs.inc.php
+++ b/views/includes/breadcrumbs.inc.php
@@ -11 +11 @@
+		// FIX: esc_html( $http_headers_categories[$_GET['category'] )   /* or esc_attr / wp_kses_post depending on context */
 		?><li><?php echo isset($http_headers_categories[$_GET['category']]) ? esc_html($http_headers_categories[sanitize_text_field(wp_unslash($_GET['category']))]) : 'Unknown'; ?></li><?php
```

### ⚫ XSS — `views/includes/breadcrumbs.inc.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/includes/breadcrumbs.inc.php
+++ b/views/includes/breadcrumbs.inc.php
@@ -15 +15 @@
+            // FIX: esc_html( $http_headers_headers[sanitize_text_field(wp_unslash($_GET['header'] )   /* or esc_attr / wp_kses_post depending on context */
             ?><li><a href="<?php echo esc_url(get_admin_url()); ?>options-general.php?page=http-headers&amp;category=<?php echo esc_attr($http_headers_headers[sanitize_text_field(wp_unslash($_GET['header']))][2]); ?>"><?php echo isset($http_headers_categories[$http_headers_headers[$_GET['header']][2]]) ? esc_html($http_headers_categories[$http_headers_headers[sanitize_text_field(wp_unslash($_GET['header']))][2]]) : 'Unknown'; ?></a></li><?php
```

### ⚫ XSS — `views/includes/breadcrumbs.inc.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/includes/breadcrumbs.inc.php
+++ b/views/includes/breadcrumbs.inc.php
@@ -16 +16 @@
+            // FIX: esc_html( $http_headers_headers[sanitize_text_field(wp_unslash($_GET['header'] )   /* or esc_attr / wp_kses_post depending on context */
             ?><li><?php echo esc_html($http_headers_headers[sanitize_text_field(wp_unslash($_GET['header']))][0]); ?></li><?php
```

---

```
======================================
Round Summary

Target:          http-headers
Version:         1.19.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
