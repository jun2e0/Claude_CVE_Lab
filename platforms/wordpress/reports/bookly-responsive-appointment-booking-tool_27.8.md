# Vulnerability Scan Report — `bookly-responsive-appointment-booking-tool` v27.8

- Generated: 2026-07-24 11:03:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c44783110b366c3e9324ce46d7755c7de827b6b84df304e7616e9f11ab056811`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `lib/utils/Common.php:87` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [interprocedural (param $url)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/lib/utils/Common.php
+++ b/lib/utils/Common.php
@@ -87 +87 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
         header( 'Location: ' . $url, true, 302 );
```

### 🟠 HEADER_INJECTION — `lib/utils/Common.php:87` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [interprocedural (param $url)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/utils/Common.php
+++ b/lib/utils/Common.php
@@ -87 +87 @@
+        // FIX: strip CR/LF and sanitize before header( $url )
         header( 'Location: ' . $url, true, 302 );
```

## Cross-verified false positives

### ⚫ LFI — `lib/base/Request.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/base/Request.php
+++ b/lib/base/Request.php
@@ -34 +34 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             parent::__construct( json_decode( file_get_contents( 'php://input' ), true ) ?: array() );
```

### ⚫ LFI — `lib/base/Request.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/base/Request.php
+++ b/lib/base/Request.php
@@ -40 +40 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             $input = file_get_contents( 'php://input' );
```

### ⚫ XSS — `backend/components/support/templates/_email_to_support.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/backend/components/support/templates/_email_to_support.php
+++ b/backend/components/support/templates/_email_to_support.php
@@ -20 +20 @@
+// FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo esc_html( $_SERVER['HTTP_REFERER'] ) ?></p>
```

---

```
======================================
Round Summary

Target:          bookly-responsive-appointment-booking-tool
Version:         27.8
Finding:         open_redirect via header_location
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      header( 'Location: ' . $url, true, 302 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
