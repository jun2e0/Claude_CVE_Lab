# Vulnerability Scan Report — `tinymce-spellcheck` v1.3

- Generated: 2026-08-10 01:36:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3db72132cd5f030d58c98c9f947953f3a0c41f6aab18e6cf5d6aa2772d6c253b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/proxy.php:66` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/proxy.php
+++ b/includes/proxy.php
@@ -66 +66 @@
+// FIX: esc_html( $data[1] )   /* or esc_attr / wp_kses_post depending on context */
 echo $data[1];
```

## Cross-verified false positives

### ⚫ LFI — `includes/proxy.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/proxy.php
+++ b/includes/proxy.php
@@ -43 +43 @@
+            // FIX: use an allowlist; validate_file($postText) and restrict to a known base dir
             $postText = trim(  file_get_contents( 'php://input' )  );
```

### ⚫ SSRF — `includes/proxy.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $path/$request)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/proxy.php
+++ b/includes/proxy.php
@@ -22 +22 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $TSpell_url, $http_args );
```

### ⚫ XSS — `includes/config-unignore.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/config-unignore.php
+++ b/includes/config-unignore.php
@@ -129 +129 @@
+   // FIX: esc_html( $ignores )   /* or esc_attr / wp_kses_post depending on context */
    <input type="hidden" name="TSpell_ignored_phrases" id="TSpell_ignored_phrases" value="<?php echo esc_attr( $ignores ); ?>">
```

---

```
======================================
Round Summary

Target:          tinymce-spellcheck
Version:         1.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      echo $data[1];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
