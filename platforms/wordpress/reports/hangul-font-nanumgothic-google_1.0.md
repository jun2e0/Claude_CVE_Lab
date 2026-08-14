# Vulnerability Scan Report — `hangul-font-nanumgothic-google` v1.0

- Generated: 2026-08-14 04:55:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `67bf6fd4d1b3c0c2e29368e6a0c071819c68826c14a3876af3e120feec1389b7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `class/ex_hf_tpl_class.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class/ex_hf_tpl_class.php
+++ b/class/ex_hf_tpl_class.php
@@ -84 +84 @@
+        // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<form method='post' action='{$_SERVER["REQUEST_URI"]}'>";
```

---

```
======================================
Round Summary

Target:          hangul-font-nanumgothic-google
Version:         1.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo "<form method='post' action='{$_SERVER["REQUEST_URI"]}'>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
