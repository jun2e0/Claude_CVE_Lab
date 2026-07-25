# Vulnerability Scan Report — `showcase-idx` v3.3.2

- Generated: 2026-07-25 03:03:01Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `99f25b34b6187da5225aa6105d8b981f3cf9aa7002ab68db50b68c3222616f38`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `3/seo.php:46` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $metadata)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/3/seo.php
+++ b/3/seo.php
@@ -46 +46 @@
+// FIX: esc_html( $metadata )   /* or esc_attr / wp_kses_post depending on context */
 echo $metadata->meta;
```

### 🟢 XSS — `3/shortcodes.php:40` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $widget)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/3/shortcodes.php
+++ b/3/shortcodes.php
@@ -40 +40 @@
+// FIX: esc_html( $widget )   /* or esc_attr / wp_kses_post depending on context */
 echo $widget->widgetScript;
```

## Cross-verified false positives

### ⚫ SSRF — `3/routes.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/3/routes.php
+++ b/3/routes.php
@@ -79 +79 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $api_url . $website_uuid . '/' . $page . '?p=1', array( 'timeout' => 30, 'httpversion' => '1.1' ) );
```

---

```
======================================
Round Summary

Target:          showcase-idx
Version:         3.3.2
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo $metadata->meta;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
