# Vulnerability Scan Report — `bookingcom-official-searchbox` v3.0.6

- Generated: 2026-07-28 05:44:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a603cecd9cfac5b5222ec040204300cdf35580936078a0946fb0a3161f15b430`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/helpers/searchbox.php:34` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/helpers/searchbox.php
+++ b/inc/helpers/searchbox.php
@@ -34 +34 @@
+// FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
 echo "<a class=\"nav-tabs{$current}\" href=\"{$url}\">{$name}</a>";
```

---

```
======================================
Round Summary

Target:          bookingcom-official-searchbox
Version:         3.0.6
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo "<a class=\"nav-tabs{$current}\" href=\"{$url}\">{$name}</a>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
