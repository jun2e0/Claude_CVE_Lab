# Vulnerability Scan Report — `advance-wc-analytics` v4.0.0

- Generated: 2026-07-29 07:23:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5bfab36c580660f3bb2828edd40cda2c00fc8c1f1bd79e12f06c053efd5e23af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/view/auth.php:197` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/view/auth.php
+++ b/inc/view/auth.php
@@ -197 +197 @@
+// FIX: esc_html( $awca_auth_settings['tracking_id'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<h6>' . $awca_auth_settings['tracking_id'] . '</h6>'; ?>
```

### 🟡 XSS — `inc/view/auth.php:219` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/view/auth.php
+++ b/inc/view/auth.php
@@ -219 +219 @@
+// FIX: esc_html( $awca_auth_settings['tracking_id'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $awca_auth_settings['tracking_id'];
```

### 🟡 XSS — `inc/view/auth.php:236` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/view/auth.php
+++ b/inc/view/auth.php
@@ -236 +236 @@
+// FIX: esc_html( $awca_show_tracking_id[1] )   /* or esc_attr / wp_kses_post depending on context */
 echo $awca_show_tracking_id[1]; ?></h6>
```

### 🟡 XSS — `inc/view/dash.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/view/dash.php
+++ b/inc/view/dash.php
@@ -86 +86 @@
+// FIX: esc_html( $awca_dash_settings['report_from'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $awca_dash_settings['report_from'];
```

### 🟡 XSS — `inc/view/dash.php:95` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/view/dash.php
+++ b/inc/view/dash.php
@@ -95 +95 @@
+// FIX: esc_html( $awca_dash_settings['report_to'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $awca_dash_settings['report_to'];
```

---

```
======================================
Round Summary

Target:          advance-wc-analytics
Version:         4.0.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo '<h6>' . $awca_auth_settings['tracking_id'] . '</h6>'; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
