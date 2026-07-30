# Vulnerability Scan Report — `printess-editor` v1.6.92

- Generated: 2026-07-30 01:33:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `77f0782018c1c9e43d08ba12120d85efa6eefe3805afe3229b19a5a77260ff8b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `includes/printess-api.php:72` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/printess-api.php
+++ b/includes/printess-api.php
@@ -72 +72 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

## Cross-verified false positives

### ⚫ XSS — `printess.php:2025` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/printess.php
+++ b/printess.php
@@ -2025 +2025 @@
+		// FIX: esc_html( $display_name )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<tr><th>' . esc_html__("Design Name", "printess-editor")  . '</th><td>' . esc_html($display_name) . '</td></tr>';
```

---

```
======================================
Round Summary

Target:          printess-editor
Version:         1.6.92
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_get( $url, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
