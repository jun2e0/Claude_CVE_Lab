# Vulnerability Scan Report — `onelogin-saml-sso` v3.6.0

- Generated: 2026-07-23 04:31:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `437029f478b2f9b00228107afcb6193dc78617ab209a4d8d5557186c5b44465d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `php/lib/Saml2/Auth.php:360` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `assert`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches assert with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches assert

**Suggested fix (diff):**

```diff
--- a/php/lib/Saml2/Auth.php
+++ b/php/lib/Saml2/Auth.php
@@ -360 +360 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $url ) + allowlist
         assert(is_string($url));
```

### 🟢 RCE — `php/lib/Saml2/Utils.php:1326` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `assert`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $algorithm/$key)]: taint reaches assert

**Suggested fix (diff):**

```diff
--- a/php/lib/Saml2/Utils.php
+++ b/php/lib/Saml2/Utils.php
@@ -1326 +1326 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $algorithm ) + allowlist
 assert(is_string($algorithm));
```

## Cross-verified false positives

### ⚫ XSS — `php/functions.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/functions.php
+++ b/php/functions.php
@@ -117 +117 @@
+	// FIX: esc_html( $login_page )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<div style="font-size: 110%;padding:8px;background: #fff;text-align: center;"><a href="'.esc_url( get_site_url().'/'.$login_page.'?saml_sso'.$redirect_to) .'">'.esc_html($saml_login_message).'</a></div>';
```

---

```
======================================
Round Summary

Target:          onelogin-saml-sso
Version:         3.6.0
Finding:         rce via assert
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      assert(is_string($url));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
