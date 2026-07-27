# Vulnerability Scan Report — `save-as-pdf-by-pdfcrowd` v4.5.8

- Generated: 2026-07-27 04:42:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7f0a469edaa6fed723511144162ec2737b22b56607093099aa1b6e26741998c1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `public/class-save-as-pdf-pdfcrowd-public.php:1604` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/public/class-save-as-pdf-pdfcrowd-public.php
+++ b/public/class-save-as-pdf-pdfcrowd-public.php
@@ -1604 +1604 @@
+            // FIX: strip CR/LF and sanitize before header( $_POST['download-id'] )
             setcookie('pdfcrowdDownloadId', $_POST['download-id'], 0, "/");
```

### 🟠 XSS — `public/class-save-as-pdf-pdfcrowd-public.php:1715` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-save-as-pdf-pdfcrowd-public.php
+++ b/public/class-save-as-pdf-pdfcrowd-public.php
@@ -1715 +1715 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_error_page($options, $code, $message);
```

### 🟠 XSS — `public/class-save-as-pdf-pdfcrowd-public.php:1731` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-save-as-pdf-pdfcrowd-public.php
+++ b/public/class-save-as-pdf-pdfcrowd-public.php
@@ -1731 +1731 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟡 XSS — `includes/class-save-as-pdf-pdfcrowd.php:261` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-save-as-pdf-pdfcrowd.php
+++ b/includes/class-save-as-pdf-pdfcrowd.php
@@ -261 +261 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟢 HEADER_INJECTION — `public/class-save-as-pdf-pdfcrowd-public.php:1725` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/public/class-save-as-pdf-pdfcrowd-public.php
+++ b/public/class-save-as-pdf-pdfcrowd-public.php
@@ -1725 +1725 @@
+// FIX: strip CR/LF and sanitize before header( $disposition )
 header("Content-Disposition: {$disposition}; filename*=UTF-8''" . rawurlencode($hook_data['file_name']));
```

### 🔵 XSS — `admin/partials/behavior.php:512` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/behavior.php
+++ b/admin/partials/behavior.php
@@ -512 +512 @@
+    // FIX: esc_html( $_GET['error-message'] )   /* or esc_attr / wp_kses_post depending on context */
     echo !empty($_GET['error-message'])
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/behavior.php:506` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/behavior.php
+++ b/admin/partials/behavior.php
@@ -506 +506 @@
+    // FIX: esc_html( $_GET['error-code'] )   /* or esc_attr / wp_kses_post depending on context */
     echo sanitize_text_field($_GET['error-code']);
```

---

```
======================================
Round Summary

Target:          save-as-pdf-by-pdfcrowd
Version:         4.5.8
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      setcookie('pdfcrowdDownloadId', $_POST['download-id'], 0, "/");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
