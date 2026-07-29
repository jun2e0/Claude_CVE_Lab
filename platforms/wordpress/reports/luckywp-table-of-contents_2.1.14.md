# Vulnerability Scan Report — `luckywp-table-of-contents` v2.1.14

- Generated: 2026-07-29 09:49:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7e413152daf386e5ba062ad8ce21b2805b8ce0228b31aa2c81dabbcc90b9bb05`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `core/wp/Settings.php:426` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/wp/Settings.php
+++ b/core/wp/Settings.php
@@ -426 +426 @@
+            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<a href="?page=' . $_GET['page'] . '&tab=' . $group['name'] . '" class="nav-tab' . ($group['name'] == $currentGroup['name'] ? ' nav-tab-active' : '') . '">' . $group['label'] . '</a>';
```

---

```
======================================
Round Summary

Target:          luckywp-table-of-contents
Version:         2.1.14
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<a href="?page=' . $_GET['page'] . '&tab=' . $group['name'] . '" class="na
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
