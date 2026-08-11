# Vulnerability Scan Report — `wp-post-disclaimer` v1.0.4

- Generated: 2026-08-11 22:38:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4fa270dde7ec0e1210804c1ae05d64fc47bc5746bf61379e1ca1ed7064ac22fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-wppd-admin.php:257` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wppd-admin.php
+++ b/includes/class-wppd-admin.php
@@ -257 +257 @@
+// FIX: esc_html( $tkey )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $tkey;?>" <?php selected($tkey, $wppd_title_tag );?>><?php echo $tag;?></option>
```

### 🟢 XSS — `includes/class-wppd-admin.php:268` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wppd-admin.php
+++ b/includes/class-wppd-admin.php
@@ -268 +268 @@
+// FIX: esc_html( $skey )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $skey;?>" <?php selected($skey, $wppd_style);?>><?php echo $style;?></option>
```

### 🟢 XSS — `includes/class-wppd-admin.php:279` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wppd-admin.php
+++ b/includes/class-wppd-admin.php
@@ -279 +279 @@
+// FIX: esc_html( $ikey )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $ikey;?>" <?php selected($ikey, $wppd_icon);?>><?php echo $icon;?></option>
```

### 🟢 XSS — `includes/class-wppd-admin.php:291` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wppd-admin.php
+++ b/includes/class-wppd-admin.php
@@ -291 +291 @@
+// FIX: esc_html( $iskey )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $iskey;?>" <?php selected($iskey, $wppd_icon_size);?>><?php echo $size;?></option>
```

---

```
======================================
Round Summary

Target:          wp-post-disclaimer
Version:         1.0.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <option value="<?php echo $tkey;?>" <?php selected($tkey, $wppd_title_tag );?>><
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
