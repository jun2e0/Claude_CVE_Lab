# Vulnerability Scan Report — `gtm-server-side` v2.3.2

- Generated: 2026-07-26 06:27:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `501edb1120d1f4146400d98c5f7c2a70241738b9bd0cb75cd2f5d7e9774cf201`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-gtm-server-side-same-origin-proxy.php:307` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-gtm-server-side-same-origin-proxy.php
+++ b/includes/class-gtm-server-side-same-origin-proxy.php
@@ -307 +307 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_remote_retrieve_body( $response );
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-gtm-server-side-same-origin-proxy.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-gtm-server-side-same-origin-proxy.php
+++ b/includes/class-gtm-server-side-same-origin-proxy.php
@@ -334 +334 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          gtm-server-side
Version:         2.3.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo wp_remote_retrieve_body( $response );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
