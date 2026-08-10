# Vulnerability Scan Report — `echbay-phonering-alo` v1.3.1

- Generated: 2026-08-10 03:59:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c11717743652c83308c1ac7bf27d10a273dfa9acc56029bf7c155554540538f0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `epa-old.php:212` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/epa-old.php
+++ b/epa-old.php
@@ -212 +212 @@
+// FIX: esc_html( $dynamic_url )   /* or esc_attr / wp_kses_post depending on context */
 echo '<link rel="stylesheet" href="' . $dynamic_url . 'style.css?v=' . $this->eb_plugin_media_version . '" type="text/css" />';
```

### 🟡 XSS — `epa-old.php:280` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/epa-old.php
+++ b/epa-old.php
@@ -280 +280 @@
+// FIX: esc_html( $main )   /* or esc_attr / wp_kses_post depending on context */
 echo $main;
```

### 🔶 FILE_UPLOAD — `epa-old.php:203` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in guest (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          echbay-phonering-alo
Version:         1.3.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo '<link rel="stylesheet" href="' . $dynamic_url . 'style.css?v=' . $this->eb
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
