# Vulnerability Scan Report — `was-this-article-helpful` v1.0.2

- Generated: 2026-07-28 05:20:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9723c1a936832aeb9c2069f7a500a96237aa7edeb10bac969019d14bb68f3757`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `index.php:295` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -295 +295 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="text" placeholder="Was this article helpful?" class="regular-text" id="wthf_question_text" name="wthf_question_text" value="<?php echo get_option('wthf_question_text'); ?>" /></td>
```

### 🟢 XSS — `index.php:301` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -301 +301 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="text" placeholder="Yes" class="regular-text" id="wthf_yes_text" name="wthf_yes_text" value="<?php echo get_option('wthf_yes_text'); ?>" /></td>
```

### 🟢 XSS — `index.php:306` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -306 +306 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="text" placeholder="No" class="regular-text" id="wthf_no_text" name="wthf_no_text" value="<?php echo get_option('wthf_no_text'); ?>" /></td>
```

### 🟢 XSS — `index.php:311` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -311 +311 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="text" placeholder="Thanks for your feedback!" class="regular-text" id="wthf_thank_text" name="wthf_thank_text" value="<?php echo get_option('wthf_thank_text'); ?>" /></td>
```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:142` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wthf_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wthf_ajax_callback() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wthf_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:141` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wthf_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wthf_ajax_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          was-this-article-helpful
Version:         1.0.2
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <td><input type="text" placeholder="Was this article helpful?" class="regular-te
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
