# Vulnerability Scan Report — `bp-profile-search` v5.9

- Generated: 2026-08-04 05:54:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85e258d3a60886f65aa9bf9e3c53f224a3457727070da2d4bc327ed0b6ac3a08`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 8 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `bps-request.php:27` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/bps-request.php
+++ b/bps-request.php
@@ -27 +27 @@
+			// FIX: strip CR/LF and sanitize before header( $cookie )
 			setcookie ($cookie, http_build_query ($_REQUEST), 0, COOKIEPATH);
```

### 🟢 XSS — `bps-admin.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $value)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bps-admin.php
+++ b/bps-admin.php
@@ -88 +88 @@
+// FIX: esc_html( $field[id] )   /* or esc_attr / wp_kses_post depending on context */
 echo "<option value='$field[id]'$selected>$field[name]</option>\n";
```

### 🟢 LFI — `bps-admin.php:196` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $form/$template)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bps-admin.php
+++ b/bps-admin.php
@@ -196 +196 @@
+// FIX: use an allowlist; validate_file($response) and restrict to a known base dir
 $response = include $located;
```

### 🟢 XSS — `bps-admin.php:203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $form/$template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bps-admin.php
+++ b/bps-admin.php
@@ -203 +203 @@
+// FIX: esc_html( $located )   /* or esc_attr / wp_kses_post depending on context */
 echo "<!-- by $located -->";
```

### 🟢 DESERIALIZE — `bps-start.php:73` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $form)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/bps-start.php
+++ b/bps-start.php
@@ -73 +73 @@
+// FIX: json_decode($meta) OR unserialize($meta, ['allowed_classes' => false])
 $meta = isset ($meta['bps_options'])? maybe_unserialize ($meta['bps_options'][0]): $default;
```

### 🟢 XSS — `bps-template.php:38` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bps-template.php
+++ b/bps-template.php
@@ -38 +38 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo '<strong style="color:red;">'. $template. '</strong><br>'. __('template not found', 'bp-profile-search');
```

### 🟢 XSS — `bps-template.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bps-template.php
+++ b/bps-template.php
@@ -44 +44 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo '<strong style="color:green;">'. $template. '</strong><br>'. __('built-in template', 'bp-profile-search');
```

### 🟢 LFI — `bps-template.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $template)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bps-template.php
+++ b/bps-template.php
@@ -49 +49 @@
+// FIX: use an allowlist; validate_file($response) and restrict to a known base dir
 $response = include $located;
```

### 🟢 XSS — `bps-template.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bps-template.php
+++ b/bps-template.php
@@ -56 +56 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo '<strong style="color:blue;">'. $template. '</strong><br>'. sprintf (__('custom template located in: %1$s', 'bp-profile-search'), $path);
```

### ⚪ XSS — `bps-request.php:79` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/bps-request.php
+++ b/bps-request.php
@@ -79 +79 @@
+		// FIX: esc_html( $request )   /* or esc_attr / wp_kses_post depending on context */
 		echo "request "; bps_print ($request);
```

---

```
======================================
Round Summary

Target:          bp-profile-search
Version:         5.9
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      setcookie ($cookie, http_build_query ($_REQUEST), 0, COOKIEPATH);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
