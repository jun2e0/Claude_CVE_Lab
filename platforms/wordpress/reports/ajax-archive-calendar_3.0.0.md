# Vulnerability Scan Report — `ajax-archive-calendar` v3.0.0

- Generated: 2026-08-10 04:16:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b5e7b9f483b37e3d70f16305e0e19116267c47c2c600f0109157731738fce55`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `ajax-archive-calendar.php:358` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax-archive-calendar.php
+++ b/ajax-archive-calendar.php
@@ -358 +358 @@
+// FIX: esc_html( $month_arg )   /* or esc_attr / wp_kses_post depending on context */
 echo ajax_ac_generate_calendar_table($month_arg, $is_bengali, $post_type, false); // echo = false, so it returns string
```

### 🟣 BROKEN_ACCESS_CONTROL — `ajax-archive-calendar.php:346` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ajax_ac`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_ac_callback() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `ajax-archive-calendar.php:358` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ajax-archive-calendar
Version:         3.0.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo ajax_ac_generate_calendar_table($month_arg, $is_bengali, $post_type, false)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
