# Vulnerability Scan Report — `kboard-widget` v1.1

- Generated: 2026-08-11 00:59:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ec34639290e029c5bf9f5144d96535dc382b73f60fbf28d2a78fdec83828393`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `skin/default/list.php:46` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/skin/default/list.php
+++ b/skin/default/list.php
@@ -46 +46 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<td class="center"><?php echo sprintf(__('You must be <a href="%s">logged in</a>.', 'kboard-widget'), wp_login_url($_SERVER['REQUEST_URI']))?></td>
```

---

```
======================================
Round Summary

Target:          kboard-widget
Version:         1.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <td class="center"><?php echo sprintf(__('You must be <a href="%s">logged in</a>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
