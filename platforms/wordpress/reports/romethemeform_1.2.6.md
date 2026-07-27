# Vulnerability Scan Report — `romethemeform` v1.2.6

- Generated: 2026-07-27 02:02:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2096cb98b25e74b6466382605705ccec00f08bffe629e1edf8b70a752bb58d16`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `modules/form/form.php:541` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/form/form.php
+++ b/modules/form/form.php
@@ -541 +541 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($form_name . '-' . $form_id .  '.csv', 'w');
```

### 🟡 LFI — `modules/form/form.php:578` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/form/form.php
+++ b/modules/form/form.php
@@ -578 +578 @@
+// FIX: use an allowlist; validate_file($form_name) and restrict to a known base dir
 readfile($form_name . '-' . $form_id .  '.csv');
```

### 🟡 XSS — `modules/form/views/form-view.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/form/views/form-view.php
+++ b/modules/form/views/form-view.php
@@ -56 +56 @@
+// FIX: esc_html( $no )   /* or esc_attr / wp_kses_post depending on context */
 echo '<td class="text-center">' . esc_html__($no, 'romethemeform') . '</td>';
```

### 🟡 XSS — `modules/form/views/form-view.php:118` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/form/views/form-view.php
+++ b/modules/form/views/form-view.php
@@ -118 +118 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo paginate_links(array(
```

### 🟡 XSS — `modules/form/views/form-view.php:166` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/form/views/form-view.php
+++ b/modules/form/views/form-view.php
@@ -166 +166 @@
+// FIX: esc_html( $no )   /* or esc_attr / wp_kses_post depending on context */
 echo '<td class="text-center">' . esc_html__($no, 'romethemeform') . '</td>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/form/form.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rformsendform`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax rformsendform() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/form/form.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_recaptcha_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_recaptcha_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `modules/form/form.php:395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/form/form.php
+++ b/modules/form/form.php
@@ -395 +395 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($recaptcha_verify_url, [
```

### ⚫ LFI — `modules/form/form.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/form/form.php
+++ b/modules/form/form.php
@@ -204 +204 @@
+        // FIX: use an allowlist; validate_file($form_id) and restrict to a known base dir
         add_post_meta($form_id, 'rtform_form_restricted', sanitize_text_field($_POST['require-login']));
```

### ⚫ LFI — `modules/form/form.php:252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/form/form.php
+++ b/modules/form/form.php
@@ -252 +252 @@
+                // FIX: use an allowlist; validate_file($_POST['require-login']) and restrict to a known base dir
                 'rtform_form_restricted'    => sanitize_text_field($_POST['require-login']),
```

---

```
======================================
Round Summary

Target:          romethemeform
Version:         1.2.6
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      $file = fopen($form_name . '-' . $form_id .  '.csv', 'w');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
