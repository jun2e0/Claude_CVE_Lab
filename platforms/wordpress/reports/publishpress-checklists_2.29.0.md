# Vulnerability Scan Report — `publishpress-checklists` v2.29.0

- Generated: 2026-09-02 22:36:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `590ca4853f8c0c00de2a5e9609af3470c5175aec8a8343331e1a398a2e65df85`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ SSRF — `core/Requirement/Openai_item.php:345` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/Requirement/Openai_item.php
+++ b/core/Requirement/Openai_item.php
@@ -345 +345 @@
+// FIX: wp_http_validate_url( $http_response ) + host allowlist before the request
 $http_response = wp_remote_post(self::OPEN_AI_API_URL, array(
```

### ⚫ XSS — `modules/settings/settings.php:447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings.php
+++ b/modules/settings/settings.php
@@ -447 +447 @@
+                    // FIX: esc_html( $_REQUEST['form-errors'] )   /* or esc_attr / wp_kses_post depending on context */
                     <p><?php echo esc_html(sanitize_text_field($_REQUEST['form-errors'][$field])); ?></p>
```

---

```
======================================
Round Summary

Target:          publishpress-checklists
Version:         2.29.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
