# Vulnerability Scan Report — `apex-digital-toolbox` v2.3.0

- Generated: 2026-09-17 10:19:12Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b267bef11142bf68e14d80057711173a81d39bb417ed5f0cfc5eb78e16dc5bfc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `hooks/hook_word_press_admin.php:137` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/hooks/hook_word_press_admin.php
+++ b/hooks/hook_word_press_admin.php
@@ -137 +137 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wrap">
```

### 🔶 PHP_OBJECT_INJECTION — `hooks/hook_woocommerce.php:623` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `hooks/hook_word_press_front.php:122` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=alternative_taxonomy_page_title, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `controllers/toolboxHookController.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/controllers/toolboxHookController.php
+++ b/controllers/toolboxHookController.php
@@ -136 +136 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $page, home_url() ) )
             wp_redirect(admin_url('admin.php') . '?page=' . $page);
```

---

```
======================================
Round Summary

Target:          apex-digital-toolbox
Version:         2.3.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo '<div class="wrap">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
