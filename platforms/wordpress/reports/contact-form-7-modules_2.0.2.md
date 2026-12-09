# Vulnerability Scan Report — `contact-form-7-modules` v2.0.2

- Generated: 2026-12-09 10:42:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c71d55a45758b9754974a4c2b737971842efd986ca86329de1a58cdc4c87a32`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `send-all-fields.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/send-all-fields.php
+++ b/send-all-fields.php
@@ -24 +24 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		print_r( $_POST );
```

### 🟠 XSS — `send-all-fields.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/send-all-fields.php
+++ b/send-all-fields.php
@@ -40 +40 @@
+		// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 		print_r( $post );
```

---

```
======================================
Round Summary

Target:          contact-form-7-modules
Version:         2.0.2
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      print_r( $_POST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
