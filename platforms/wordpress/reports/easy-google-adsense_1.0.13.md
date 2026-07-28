# Vulnerability Scan Report — `easy-google-adsense` v1.0.13

- Generated: 2026-07-28 01:56:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `16d652007ded8c81e7e9f03b4a894928364b547fe31c16b2917dc914b197e4fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `main.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -190 +190 @@
+// FIX: esc_html( $options['generate_ads_txt'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="ega_generate_ads_txt" type="checkbox" id="ega_generate_ads_txt" <?php if(isset($options['generate_ads_txt']) && $options['generate_ads_txt'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 XSS — `main.php:198` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -198 +198 @@
+// FIX: esc_html( $options['no_ads_for_admins'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="ega_no_ads_for_admins" type="checkbox" id="ega_no_ads_for_admins" <?php if(isset($options['no_ads_for_admins']) && $options['no_ads_for_admins'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 XSS — `main.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -232 +232 @@
+// FIX: esc_html( $ads_txt_content )   /* or esc_attr / wp_kses_post depending on context */
 echo $ads_txt_content;
```

---

```
======================================
Round Summary

Target:          easy-google-adsense
Version:         1.0.13
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <input name="ega_generate_ads_txt" type="checkbox" id="ega_generate_ads_txt" <?p
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
