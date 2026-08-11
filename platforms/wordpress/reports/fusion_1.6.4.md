# Vulnerability Scan Report — `fusion` v1.6.4

- Generated: 2026-08-11 08:36:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7f1d2771ce9b9377dd87e21d75194c53a9ac394da72ed740988703d0b32be1cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/classes/button.php:223` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/button.php
+++ b/includes/classes/button.php
@@ -223 +223 @@
+// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 echo FusionCore::get_input_field($param, $param_value);
```

### 🟡 XSS — `fusion-core.php:1342` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fusion-core.php
+++ b/fusion-core.php
@@ -1342 +1342 @@
+// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 echo self::get_input_field($param, $param_value);
```

### 🟡 XSS — `fusion-core.php:1490` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fusion-core.php
+++ b/fusion-core.php
@@ -1490 +1490 @@
+// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 echo self::get_input_field($param, $param_value);
```

### 🟡 XSS — `includes/classes/extend.php:237` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/extend.php
+++ b/includes/classes/extend.php
@@ -237 +237 @@
+// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 echo FusionCore::get_input_field($param, $param_value);
```

### 🟡 XSS — `includes/classes/tabs.php:397` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/tabs.php
+++ b/includes/classes/tabs.php
@@ -397 +397 @@
+// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 echo FusionCore::get_input_field($param, $param_value);
```

### 🟡 XSS — `includes/classes/tabs.php:514` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/tabs.php
+++ b/includes/classes/tabs.php
@@ -514 +514 @@
+// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 echo FusionCore::get_input_field($param, $param_value);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/query.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fsn_ajax_get_posts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_get_posts() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fsn-query'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fusion
Version:         1.6.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      echo FusionCore::get_input_field($param, $param_value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
