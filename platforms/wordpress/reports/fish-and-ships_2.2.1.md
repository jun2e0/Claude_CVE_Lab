# Vulnerability Scan Report — `fish-and-ships` v2.2.1

- Generated: 2026-08-19 01:56:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a5df75d01153e50f7130b8de3830c82a13b15ad60909c774e06df490f5e26824`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `fish-and-ships.php:3129` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fish-and-ships.php
+++ b/fish-and-ships.php
@@ -3129 +3129 @@
+// FIX: use an allowlist; validate_file($help) and restrict to a known base dir
 $help = file_get_contents(WC_FNS_PATH . 'help/' . ($lang == 'en' ? '' : ($lang . '/') ) . $what . '.html');
```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/wizard.php:256` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_wizard_action is [NO-GUARD | HIGH] with guard=wp_ajax_wc_fns_wizard and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/local-news-n-pointers.php:261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/local-news-n-pointers.php
+++ b/includes/local-news-n-pointers.php
@@ -261 +261 @@
+	// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 	print_r($_GET);
```

### ⚫ XSS — `includes/local-news-n-pointers.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/local-news-n-pointers.php
+++ b/includes/local-news-n-pointers.php
@@ -262 +262 @@
+	// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 	print_r($_POST);
```

---

```
======================================
Round Summary

Target:          fish-and-ships
Version:         2.2.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $help = file_get_contents(WC_FNS_PATH . 'help/' . ($lang == 'en' ? '' : ($lang .
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
