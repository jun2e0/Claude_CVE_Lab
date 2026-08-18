# Vulnerability Scan Report — `ceske-sluzby` v0.5

- Generated: 2026-08-18 02:21:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e3bd5216ed17b54e940d24788062a0a16dbe6a669ef026d11e2b2c13025018a4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `ceske-sluzby.php:863` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ceske-sluzby.php
+++ b/ceske-sluzby.php
@@ -863 +863 @@
+// FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
 echo $format;
```

### 🔶 XSS — `ceske-sluzby.php:104` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wc_ceske_sluzby_heureka_konverze-api)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `ceske-sluzby.php:106` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wc_ceske_sluzby_heureka_konverze-api)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `ceske-sluzby.php:715` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ceske-sluzby.php
+++ b/ceske-sluzby.php
@@ -715 +715 @@
+      // FIX: esc_html( $heureka_kategorie )   /* or esc_attr / wp_kses_post depending on context */
       <input name="ceske-sluzby-xml-heureka-kategorie" id="ceske-sluzby-xml-heureka-kategorie" type="text" value="<?php echo esc_attr( $heureka_kategorie ); ?>" />
```

---

```
======================================
Round Summary

Target:          ceske-sluzby
Version:         0.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo $format;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
