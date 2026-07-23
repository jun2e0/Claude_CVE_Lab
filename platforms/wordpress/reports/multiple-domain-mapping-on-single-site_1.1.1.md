# Vulnerability Scan Report — `multiple-domain-mapping-on-single-site` v1.1.1

- Generated: 2026-07-23 07:42:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c16110bfc2e0e7e237f0a6072cc3edd2c6d6abf1db945e5113ee676e786095f4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ XSS — `multidomainmapping.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multidomainmapping.php
+++ b/multidomainmapping.php
@@ -242 +242 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a href="?page='. plugin_basename(__FILE__) .'&amp;tab=mappings" class="nav-tab ' . ($active_tab == 'mappings' ? 'nav-tab-active ' : '') . '">' . esc_html__('Mappings', 'falke_mdm') . '</a>';
```

### ⚫ XSS — `multidomainmapping.php:243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multidomainmapping.php
+++ b/multidomainmapping.php
@@ -243 +243 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a href="?page='. plugin_basename(__FILE__) .'&amp;tab=settings" class="nav-tab ' . ($active_tab == 'settings' ? 'nav-tab-active ' : '') . '">' . esc_html__('Settings', 'falke_mdm') . '</a>';
```

### ⚫ XSS — `multidomainmapping.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multidomainmapping.php
+++ b/multidomainmapping.php
@@ -244 +244 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a href="?page='. plugin_basename(__FILE__) .'&amp;tab=advanced" class="nav-tab nav-tab-featured ' . ($active_tab == 'advanced' ? 'nav-tab-active ' : '') . '">' . esc_html__('Advanced', 'falke_mdm') . '</a>';
```

### ⚫ XSS — `multidomainmapping.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multidomainmapping.php
+++ b/multidomainmapping.php
@@ -245 +245 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a href="?page='. plugin_basename(__FILE__) .'&amp;tab=help" class="nav-tab ' . ($active_tab == 'help' ? 'nav-tab-active ' : '') . '">' . esc_html__('Help', 'falke_mdm') . '</a>';
```

### ⚫ XSS — `multidomainmapping.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multidomainmapping.php
+++ b/multidomainmapping.php
@@ -367 +367 @@
+			// FIX: esc_html( $options['php_server'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<p><label><input type="radio" name="falke_mdm_settings[php_server]" value="HTTP_HOST" '. checked('HTTP_HOST', $options['php_server'], false ) .' />$_SERVER["HTTP_HOST"] ('. esc_html__('recommended for nginx', 'falke_mdm') .')</label></p>';
```

---

```
======================================
Round Summary

Target:          multiple-domain-mapping-on-single-site
Version:         1.1.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
