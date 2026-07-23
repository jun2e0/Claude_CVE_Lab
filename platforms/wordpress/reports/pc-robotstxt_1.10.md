# Vulnerability Scan Report — `pc-robotstxt` v1.10

- Generated: 2026-07-23 04:36:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85003d540f5dd312cdd02b7922237ad6c6c04f7c30b621ab4ef8a74f9beb755a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `pc-robotstxt.php:109` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pc-robotstxt.php
+++ b/pc-robotstxt.php
@@ -109 +109 @@
+			// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 			echo $output;
```

### 🟢 XSS — `admin.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -53 +53 @@
+// FIX: esc_html( $options['remove_settings'] )   /* or esc_attr / wp_kses_post depending on context */
 if ( $options['remove_settings'] ) echo 'checked="checked"';
```

---

```
======================================
Round Summary

Target:          pc-robotstxt
Version:         1.10
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
