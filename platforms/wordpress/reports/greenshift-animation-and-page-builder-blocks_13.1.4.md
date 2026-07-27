# Vulnerability Scan Report — `greenshift-animation-and-page-builder-blocks` v13.1.4

- Generated: 2026-07-27 09:54:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3865a2d856aa47a90f645b657a5a5a3ba3b5aa9e285d2ce0c9d48258139a1454`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/importer.php:252` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/importer.php
+++ b/includes/importer.php
@@ -252 +252 @@
+// FIX: esc_html( $importcontent )   /* or esc_attr / wp_kses_post depending on context */
 echo $importcontent; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟣 BROKEN_ACCESS_CONTROL — `settings.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gspb_generate_stylebook`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gspb_generate_stylebook() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `blockrender/element/block.php:1037` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/blockrender/element/block.php
+++ b/blockrender/element/block.php
@@ -1037 +1037 @@
+// FIX: wp_http_validate_url( $verify_response ) + host allowlist before the request
 $verify_response = wp_remote_post($verify_url, array(
```

---

```
======================================
Round Summary

Target:          greenshift-animation-and-page-builder-blocks
Version:         13.1.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo $importcontent; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEs
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
