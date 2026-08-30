# Vulnerability Scan Report — `juiz-lang-attributes` v1.3.1

- Generated: 2026-08-30 00:46:15Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2da62ae954e03869fc5bf2ffb015e25a56f3eb4d9b0ad3334b34d2867e7eb576`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/admin/custom-meta-boxes.php:97` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/custom-meta-boxes.php
+++ b/inc/admin/custom-meta-boxes.php
@@ -97 +97 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'juizl_hreflang_mb', $output, $post );
```

### 🟢 XSS — `inc/front/wp-head.php:38` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/front/wp-head.php
+++ b/inc/front/wp-head.php
@@ -38 +38 @@
+// FIX: esc_html( $links )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'juiz_lang_wp_head', $links, $juizl_meta );
```

### 🔶 XSS — `inc/front/wp-head.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_juizl-hreflang)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `inc/functions/sanitize.php:18` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in array_map_r - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          juiz-lang-attributes
Version:         1.3.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo apply_filters( 'juizl_hreflang_mb', $output, $post );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
