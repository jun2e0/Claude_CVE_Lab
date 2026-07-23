# Vulnerability Scan Report — `oopspam-anti-spam` v1.2.75

- Generated: 2026-07-23 13:38:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d7a6264f085e744fd972e1ac7161f405b3c9ef2970d2e253fcd01acded68650a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟢 XSS — `oopspam-antispam.php:1417` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/oopspam-antispam.php
+++ b/oopspam-antispam.php
@@ -1417 +1417 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response->get_error_message();
```

### 🟢 XSS — `setup-wizard.php:426` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/setup-wizard.php
+++ b/setup-wizard.php
@@ -426 +426 @@
+// FIX: esc_html( $specific_checked )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" id="oopspam-region-specific" name="oopspam-region" value="specific" <?php echo $specific_checked; ?>>
```

### 🟢 XSS — `setup-wizard.php:431` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/setup-wizard.php
+++ b/setup-wizard.php
@@ -431 +431 @@
+// FIX: esc_html( $international_checked )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" id="oopspam-region-international" name="oopspam-region" value="international" <?php echo $international_checked; ?>>
```

### 🟢 XSS — `setup-wizard.php:436` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/setup-wizard.php
+++ b/setup-wizard.php
@@ -436 +436 @@
+// FIX: esc_html( $skip_checked )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" id="oopspam-region-skip" name="oopspam-region" value="skip" <?php echo $skip_checked; ?>>
```

### 🟣 BROKEN_ACCESS_CONTROL — `options.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oopspam_dismiss_oopvulns_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax oopspam_dismiss_oopvulns_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `options.php:2483` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oopspam_dismiss_rate_limit_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax oopspam_dismiss_rate_limit_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `integration/WooCommerce.php:1242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/integration/WooCommerce.php
+++ b/integration/WooCommerce.php
@@ -1242 +1242 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

### ⚫ LFI — `integration/WooCommerce.php:1279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/integration/WooCommerce.php
+++ b/integration/WooCommerce.php
@@ -1279 +1279 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

### ⚫ LFI — `integration/WooCommerce.php:1317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/integration/WooCommerce.php
+++ b/integration/WooCommerce.php
@@ -1317 +1317 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

### ⚫ XSS — `options.php:5158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -5158 +5158 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wp_oopspam_settings_page&tab=general" class="nav-tab <?php echo esc_attr($active_tab == 'general' ? 'nav-tab-active' : ''); ?>">General</a>
```

### ⚫ XSS — `options.php:5159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -5159 +5159 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wp_oopspam_settings_page&tab=privacy" class="nav-tab <?php echo esc_attr($active_tab == 'privacy' ? 'nav-tab-active' : ''); ?>">Privacy</a>
```

### ⚫ XSS — `options.php:5160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -5160 +5160 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wp_oopspam_settings_page&tab=manual_moderation" class="nav-tab <?php echo esc_attr($active_tab == 'manual_moderation' ? 'nav-tab-active' : ''); ?>">Manual Moderation</a>
```

### ⚫ XSS — `options.php:5161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -5161 +5161 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wp_oopspam_settings_page&tab=rate_limiting" class="nav-tab <?php echo esc_attr($active_tab == 'rate_limiting' ? 'nav-tab-active' : ''); ?>">Rate Limiting</a>
```

### ⚫ XSS — `options.php:5162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -5162 +5162 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wp_oopspam_settings_page&tab=ip_filtering" class="nav-tab <?php echo esc_attr($active_tab == 'ip_filtering' ? 'nav-tab-active' : ''); ?>">IP Filtering</a>
```

### ⚫ XSS — `options.php:5163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -5163 +5163 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wp_oopspam_settings_page&tab=contextai" class="nav-tab <?php echo esc_attr($active_tab == 'contextai' ? 'nav-tab-active' : ''); ?>">Contextual Detection</a>
```

### ⚫ XSS — `options.php:5164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -5164 +5164 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wp_oopspam_settings_page&tab=misc" class="nav-tab <?php echo esc_attr($active_tab == 'misc' ? 'nav-tab-active' : ''); ?>">Misc</a>
```

---

```
======================================
Round Summary

Target:          oopspam-anti-spam
Version:         1.2.75
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 10
Root Cause:      echo $response->get_error_message();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
