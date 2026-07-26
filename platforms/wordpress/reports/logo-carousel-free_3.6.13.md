# Vulnerability Scan Report — `logo-carousel-free` v3.6.13

- Generated: 2026-07-26 03:03:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9ff2773e48265a71cf6cb2cb77357e54a1f875e0775a7eb5bfe4d6e8ef26f20`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `admin/views/sp-framework/classes/metabox-options.class.php:547` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/sp-framework/classes/metabox-options.class.php
+++ b/admin/views/sp-framework/classes/metabox-options.class.php
@@ -547 +547 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 					$data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/views/notices/offer-banner.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:shapedplugin_dismiss_offer_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_offer_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/views/notices/review.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sp-lcfree-never-show-review-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-logo-carousel-import-export.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-logo-carousel-import-export.php
+++ b/includes/class-logo-carousel-import-export.php
@@ -109 +109 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($export, JSON_PRETTY_PRINT);
```

---

```
======================================
Round Summary

Target:          logo-carousel-free
Version:         3.6.13
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
