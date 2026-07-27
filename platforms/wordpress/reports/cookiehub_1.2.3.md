# Vulnerability Scan Report — `cookiehub` v1.2.3

- Generated: 2026-07-27 11:25:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `33ff0b32cf4bf4df17eabd3450d0cdfad342f9a20ace7bb61c665beca24b3d3b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 9 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/ch-generate.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -88 +88 @@
+// FIX: esc_html( $options['dcchub_analytics_body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo dcchub_update_script($options['dcchub_analytics_body'], 'analytics');
```

### 🟢 XSS — `includes/ch-generate.php:93` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -93 +93 @@
+// FIX: esc_html( $options['dcchub_marketing_body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo dcchub_update_script($options['dcchub_marketing_body'], 'marketing');
```

### 🟢 XSS — `includes/ch-generate.php:98` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -98 +98 @@
+// FIX: esc_html( $options['dcchub_preferences_body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo dcchub_update_script($options['dcchub_preferences_body'], 'preferences');
```

### 🟢 XSS — `includes/ch-generate.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -103 +103 @@
+// FIX: esc_html( $options['dcchub_other_body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo dcchub_update_script($options['dcchub_other_body'], 'other');
```

### 🟢 XSS — `includes/ch-generate.php:128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -128 +128 @@
+// FIX: esc_html( $baseUrl )   /* or esc_attr / wp_kses_post depending on context */
 echo "<script src=\"" . $baseUrl . ($options['dcchub_api_key']) . ".js\"></script>
```

### 🟢 XSS — `includes/ch-generate.php:158` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -158 +158 @@
+// FIX: esc_html( $options['dcchub_analytics_head'] )   /* or esc_attr / wp_kses_post depending on context */
 echo dcchub_update_script($options['dcchub_analytics_head'], 'analytics');
```

### 🟢 XSS — `includes/ch-generate.php:163` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -163 +163 @@
+// FIX: esc_html( $options['dcchub_marketing_head'] )   /* or esc_attr / wp_kses_post depending on context */
 echo dcchub_update_script($options['dcchub_marketing_head'], 'marketing');
```

### 🟢 XSS — `includes/ch-generate.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -168 +168 @@
+// FIX: esc_html( $options['dcchub_preferences_head'] )   /* or esc_attr / wp_kses_post depending on context */
 echo dcchub_update_script($options['dcchub_preferences_head'], 'preferences');
```

### 🟢 XSS — `includes/ch-generate.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ch-generate.php
+++ b/includes/ch-generate.php
@@ -173 +173 @@
+// FIX: esc_html( $options['dcchub_other_head'] )   /* or esc_attr / wp_kses_post depending on context */
 echo dcchub_update_script($options['dcchub_other_head'], 'other');
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ch-api.php:2` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_domain_code`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_domain_code() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ch-api.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_advanced_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_advanced_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ch-api.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:register_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax register_account() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ch-api.php:147` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:register_domain_code`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax register_domain_code() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cookiehub
Version:         1.2.3
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      echo dcchub_update_script($options['dcchub_analytics_body'], 'analytics');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
