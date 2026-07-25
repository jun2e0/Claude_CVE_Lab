# Vulnerability Scan Report — `qr-redirector` v2.0.4

- Generated: 2026-07-25 02:02:42Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `58ff5ad55b25f6b072ab4d63b686916d9e9efc85e850279a26e1a7a487a82924`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 13 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `qr-redirector.php:123` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -123 +123 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 header( 'Location: '.$url, true );
```

### 🟢 HEADER_INJECTION — `qr-redirector.php:123` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -123 +123 @@
+// FIX: strip CR/LF and sanitize before header( $url )
 header( 'Location: '.$url, true );
```

### 🟢 OPEN_REDIRECT — `qr-redirector.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -127 +127 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 header( 'Location: '.$url, true, $response );
```

### 🟢 HEADER_INJECTION — `qr-redirector.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -127 +127 @@
+// FIX: strip CR/LF and sanitize before header( $url )
 header( 'Location: '.$url, true, $response );
```

### 🟢 XSS — `qr-redirector.php:270` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -270 +270 @@
+// FIX: esc_html( $ecl )   /* or esc_attr / wp_kses_post depending on context */
 if($ecl == "L") { echo ' selected="selected"'; }
```

### 🟢 XSS — `qr-redirector.php:322` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -322 +322 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 if($response == "301") { echo ' selected="selected"'; }
```

### 🟢 XSS — `qr-redirector.php:343` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -343 +343 @@
+// FIX: esc_html( $fgcolor )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input class="color-field" name="qr_redirect[qr_fg_color]" value="'.$fgcolor.'" />';
```

### 🟢 XSS — `qr-redirector.php:347` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -347 +347 @@
+// FIX: esc_html( $bgcolor )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input class="color-field" name="qr_redirect[qr_bg_color]" value="'.$bgcolor.'" />';
```

### 🟢 XSS — `qr-redirector.php:394` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -394 +394 @@
+// FIX: esc_html( $count )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="qr-clearcount">This QR has redirected <strong><span id="qr_count_value">'.$count.'</span></strong> time(s).';
```

### 🟢 XSS — `qr-redirector.php:567` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -567 +567 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="qr_redirect_response_'.$id.'">'.get_post_meta( $id, 'qr_redirect_response', true ).'</div>';
```

### 🟢 XSS — `qr-redirector.php:580` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -580 +580 @@
+// FIX: esc_html( $qr_size )   /* or esc_attr / wp_kses_post depending on context */
 echo $qr_size.'x'.$qr_size.' pixels';
```

### 🟢 XSS — `qr-redirector.php:593` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -593 +593 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $id, 'qr_redirect_ecl', true );
```

### 🟢 XSS — `qr-redirector.php:602` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/qr-redirector.php
+++ b/qr-redirector.php
@@ -602 +602 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $id, 'qr_redirect_count', true );
```

### 🟣 BROKEN_ACCESS_CONTROL — `qr-redirector.php:207` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qr_clear_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax qr_clear_count() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          qr-redirector
Version:         2.0.4
Finding:         open_redirect via header_location
Status:          likely_true_positive_dataflow
Candidates:      14  FalsePositives(x-verified): 0
Root Cause:      header( 'Location: '.$url, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
