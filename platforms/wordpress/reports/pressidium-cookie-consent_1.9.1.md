# Vulnerability Scan Report — `pressidium-cookie-consent` v1.9.1

- Generated: 2026-08-02 07:18:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `41e7392fd4d0d95bf8e06add11540fc727a282df7b73539ece0246353092be5f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/Proxy/Proxy.php:279` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Proxy/Proxy.php
+++ b/includes/Proxy/Proxy.php
@@ -279 +279 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_remote_retrieve_body( $response );
```

## Cross-verified false positives

### ⚫ LFI — `includes/Proxy/Proxy.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Proxy/Proxy.php
+++ b/includes/Proxy/Proxy.php
@@ -229 +229 @@
+        // FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
         $raw_body = file_get_contents( 'php://input' ) ?: '';
```

---

```
======================================
Round Summary

Target:          pressidium-cookie-consent
Version:         1.9.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo wp_remote_retrieve_body( $response );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
