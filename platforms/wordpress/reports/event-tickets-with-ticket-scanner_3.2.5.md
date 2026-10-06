# Vulnerability Scan Report — `event-tickets-with-ticket-scanner` v3.2.5

- Generated: 2026-10-06 11:04:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c18e6feada39b269103b4e55a289cde26ea629e171015e43e851169a1212dd5e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/wallet/class-wallet-rest.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/wallet/class-wallet-rest.php
+++ b/includes/wallet/class-wallet-rest.php
@@ -55 +55 @@
+					// FIX: strip CR/LF and sanitize before header( $origin )
 					header('Access-Control-Allow-Origin: ' . $origin);
```

### 🟠 HEADER_INJECTION — `includes/wallet/class-wallet-rest.php:70` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/wallet/class-wallet-rest.php
+++ b/includes/wallet/class-wallet-rest.php
@@ -70 +70 @@
+						// FIX: strip CR/LF and sanitize before header( $origin )
 						header('Access-Control-Allow-Origin: ' . $origin);
```

### 🟠 XSS — `vendors/phpqrcode/index.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/vendors/phpqrcode/index.php
+++ b/vendors/phpqrcode/index.php
@@ -72 +72 @@
-    echo '<img src="'.$PNG_WEB_DIR.basename($filename).'" /><hr/>';  
+    // FIX: esc_html( $PNG_WEB_DIR )   /* or esc_attr / wp_kses_post depending on context */
+    echo '<img src="'.$PNG_WEB_DIR.basename($filename).'" /><hr/>';
```

### 🟢 HEADER_INJECTION — `includes/congress/class-congress-api.php:89` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/congress/class-congress-api.php
+++ b/includes/congress/class-congress-api.php
@@ -89 +89 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('ETag', '"' . strtotime($congress['updated_at']) . '"');
```

### 🔶 PHP_OBJECT_INJECTION — `includes/woocommerce/class-product.php:1021` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/woocommerce/class-product.php:1035` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `SASO_EVENTTICKETS.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/SASO_EVENTTICKETS.php
+++ b/SASO_EVENTTICKETS.php
@@ -61 +61 @@
+						// FIX: use an allowlist; validate_file($putdata) and restrict to a known base dir
 						$putdata = file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          event-tickets-with-ticket-scanner
Version:         3.2.5
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      header('Access-Control-Allow-Origin: ' . $origin);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
