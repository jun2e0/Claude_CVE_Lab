# Vulnerability Scan Report — `aruba-hispeed-cache` v3.0.14

- Generated: 2026-07-28 14:43:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe23c1ffc02e03d2ecd683478491e541304eb0b8077b92d892f32ebab63a5c9c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/AHSC_Warmer.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ahcs_cache_warmer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ahsc_cache_warmer_ajax_action() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/AHSC_Warmer.php:6` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ahcs_cache_warmer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ahsc_cache_warmer_ajax_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `aruba-hispeed-cache.php:606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/aruba-hispeed-cache.php
+++ b/aruba-hispeed-cache.php
@@ -606 +606 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $result );
```

### ⚫ XSS — `aruba-hispeed-cache.php:734` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/aruba-hispeed-cache.php
+++ b/aruba-hispeed-cache.php
@@ -734 +734 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $result );
```

---

```
======================================
Round Summary

Target:          aruba-hispeed-cache
Version:         3.0.14
Finding:         broken_access_control via unauth-ajax:ahcs_cache_warmer
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      ahcs_cache_warmer -> ahsc_cache_warmer_ajax_action()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
