# Vulnerability Scan Report — `views-for-ninja-forms` v3.3.3

- Generated: 2026-07-18 13:47:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `501ceb124126b720b98947eec072a51f687203f949fdbae7d53dee98b9c98531`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `inc/admin/class-nf-views-ajax.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-nf-views-ajax.php
+++ b/inc/admin/class-nf-views-ajax.php
@@ -25 +25 @@
+		// FIX: esc_html( $_POST['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo nf_views_lite_get_ninja_form_fields( $_POST['form_id'] );
```

---

```
======================================
Round Summary

Target:          views-for-ninja-forms
Version:         3.3.3
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo nf_views_lite_get_ninja_form_fields( $_POST['form_id'] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
