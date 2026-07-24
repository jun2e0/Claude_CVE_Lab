# Vulnerability Scan Report — `send-pdf-for-contact-form-7` v1.0.3.9

- Generated: 2026-07-24 01:58:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `72aa8a70d885acc8fce056c2f9c219d1e3d4fd88bc621226d935af6919e9ea69`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/generate.php:323` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data/$idForm); second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/classes/generate.php
+++ b/classes/generate.php
@@ -323 +323 @@
+// FIX: esc_html( $mpdf )   /* or esc_attr / wp_kses_post depending on context */
 $mpdf->SetProtection(array('print','fill-forms'), $pdfPassword, $pdfPassword, 128);
```

### 🟢 XSS — `classes/send-pdf.php:1398` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $ref)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/classes/send-pdf.php
+++ b/classes/send-pdf.php
@@ -1398 +1398 @@
+// FIX: esc_html( $ref )   /* or esc_attr / wp_kses_post depending on context */
 if(!$ref or !$ref) { die('No reference!'); }
```

### 🔵 HEADER_INJECTION — `classes/send-pdf.php:78` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/send-pdf.php
+++ b/classes/send-pdf.php
@@ -78 +78 @@
+                    // FIX: strip CR/LF and sanitize before header( $_GET['idform'] )
                     header("Content-Disposition: attachment; filename=\"sendpdfcf7_export_".esc_html($_GET['idform']).".csv\";" );
```

### 🔵 HEADER_INJECTION — `classes/send-pdf.php:265` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/send-pdf.php
+++ b/classes/send-pdf.php
@@ -265 +265 @@
+        // FIX: strip CR/LF and sanitize before header( $_POST['wpcf7pdf_export_id'] )
         header('Content-Disposition: attachment; filename=wpcf7pdf-settings-export-'.esc_html($_POST['wpcf7pdf_export_id']).'-'.gmdate('m-d-Y').'.json');
```

## Cross-verified false positives

### ⚫ LFI — `classes/generate.php:439` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $idForm); second-order stored->read]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/classes/generate.php
+++ b/classes/generate.php
@@ -439 +439 @@
+// FIX: use an allowlist; validate_file($fpCsv) and restrict to a known base dir
 $fpCsv = fopen($createDirectory.'/preview-'.esc_html($idForm).'.csv', 'w+'); /* phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen */
```

### ⚫ DESERIALIZE — `classes/send-pdf.php:327` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/send-pdf.php
+++ b/classes/send-pdf.php
@@ -327 +327 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings        = maybe_unserialize( $settings );
```

### ⚫ XSS — `views/send-pdf-admin.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/send-pdf-admin.php
+++ b/views/send-pdf-admin.php
@@ -336 +336 @@
+                    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                     <form method="post" action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>" name="displayform" id="displayform">
```

### ⚫ XSS — `views/send-pdf-admin.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/send-pdf-admin.php
+++ b/views/send-pdf-admin.php
@@ -360 +360 @@
+                            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                             <form method="post" action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>" name="resettmp" id="resettmp">
```

---

```
======================================
Round Summary

Target:          send-pdf-for-contact-form-7
Version:         1.0.3.9
Finding:         xss via print
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      $mpdf->SetProtection(array('print','fill-forms'), $pdfPassword, $pdfPassword, 12
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
