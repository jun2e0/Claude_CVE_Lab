# Vulnerability Scan Report — `faqly-ultimate-faq` v1.2.1

- Generated: 2026-07-29 01:56:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ddf231815219d7d2d3439b3038cc57142a46422d8dd381c4324853fece2993e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ajax/ajax.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:faqly_load_faq_content`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler faqly_load_faq_content() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-faq-metabox.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:faqly_get_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax faqly_get_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/fetch-api.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/fetch-api.php
+++ b/includes/fetch-api.php
@@ -15 +15 @@
+// FIX: use an allowlist; validate_file($postData) and restrict to a known base dir
 $postData = json_decode(file_get_contents('php://input'), true);
```

### ⚫ SSRF — `ajax/ajax.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.php
+++ b/ajax/ajax.php
@@ -42 +42 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, $args);
```

### ⚫ DESERIALIZE — `ajax/ajax.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.php
+++ b/ajax/ajax.php
@@ -319 +319 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 update_post_meta($new_post_id, sanitize_key($meta_key), maybe_unserialize($meta_value));
```

---

```
======================================
Round Summary

Target:          faqly-ultimate-faq
Version:         1.2.1
Finding:         broken_access_control via unauth-ajax:faqly_load_faq_content
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      faqly_load_faq_content -> faqly_load_faq_content()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
