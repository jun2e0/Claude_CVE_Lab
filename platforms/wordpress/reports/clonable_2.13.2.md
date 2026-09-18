# Vulnerability Scan Report — `clonable` v2.13.2

- Generated: 2026-09-18 00:27:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `57c32b2821c90b2bab6c59dcd77b060a9df339e1ed80c8a7a3481872b0347da7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `services/SubfolderService.php:138` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/services/SubfolderService.php
+++ b/services/SubfolderService.php
@@ -138 +138 @@
+            // FIX: esc_html( $clonable_response )   /* or esc_attr / wp_kses_post depending on context */
             echo $clonable_response->get_body();
```

### 🟠 XSS — `traits/HasSections.php:21` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/traits/HasSections.php
+++ b/traits/HasSections.php
@@ -21 +21 @@
+// FIX: esc_html( $existing_query_filter )   /* or esc_attr / wp_kses_post depending on context */
 <a class="current" href="<?php echo ($existing_query_filter . $slug) ?>">
```

### 🟠 XSS — `traits/HasSections.php:25` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/traits/HasSections.php
+++ b/traits/HasSections.php
@@ -25 +25 @@
+// FIX: esc_html( $existing_query_filter )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo ($existing_query_filter . $slug) ?>">
```

### 🔶 XSS — `views/EmailTranslationsView.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=clonable_email_translations_excluded_addresses)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/LanguageTagView.php:169` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=clonable_langtag_switch)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/SettingsView.php:60` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=clonable_max_proxy_timeout)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/SettingsView.php:117` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=clonable_subfolder_clone_origin_domain)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `services/SubfolderService.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/services/SubfolderService.php
+++ b/services/SubfolderService.php
@@ -187 +187 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             return (file_get_contents('php://input') ?? null);
```

---

```
======================================
Round Summary

Target:          clonable
Version:         2.13.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      echo $clonable_response->get_body();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
