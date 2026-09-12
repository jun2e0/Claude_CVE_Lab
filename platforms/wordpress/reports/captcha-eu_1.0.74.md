# Vulnerability Scan Report — `captcha-eu` v1.0.74

- Generated: 2026-09-12 11:25:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fb2e6b48739392b99785faa5a39b06c6939b1f4b6f9d6d7fcd3f7896dd138804`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `src/Admin.php:1237` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin.php
+++ b/src/Admin.php
@@ -1237 +1237 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_remote_retrieve_body($data);
```

### 🔶 SSRF — `src/Admin.php:1231` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in rest_challenge, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Admin.php:1293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin.php
+++ b/src/Admin.php
@@ -1293 +1293 @@
+                    // FIX: esc_html( $_POST['cpt_error'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div class="um-field-error" ><span class="um-field-arrow"><i class="um-faicon-caret-up"></i></span>' . esc_html($_POST['cpt_error']) . '</div>';
```

### ⚫ XSS — `src/Admin.php:1299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin.php
+++ b/src/Admin.php
@@ -1299 +1299 @@
+                    // FIX: esc_html( $_POST['cpt_error'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div class="um-field-error" ><span class="um-field-arrow"><i class="um-faicon-caret-up"></i></span>' . esc_html($_POST['cpt_error']) . '</div>';
```

---

```
======================================
Round Summary

Target:          captcha-eu
Version:         1.0.74
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo wp_remote_retrieve_body($data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
