# Vulnerability Scan Report — `wp-forecast` v9.9

- Generated: 2026-07-29 05:45:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `efb4139449fdd8fe3bccc25105ca5f6d66cba8e7167ccc089ef19abadbb896b7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `wp-forecast.php:480` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-forecast.php
+++ b/wp-forecast.php
@@ -480 +480 @@
+// FIX: json_decode($weather) OR unserialize($weather, ['allowed_classes' => false])
 $weather = maybe_unserialize( wpf_get_option( 'wp-forecast-cache' . $wpfcid ) );
```

### 🟢 DESERIALIZE — `funclib.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $wpfcid)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/funclib.php
+++ b/funclib.php
@@ -139 +139 @@
+// FIX: json_decode($av) OR unserialize($av, ['allowed_classes' => false])
 $av = maybe_unserialize( $opt );
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-forecast-admin.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpf_search_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpf_search_ajax() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-forecast-admin.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpf_check_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpf_check_ajax() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-forecast-admin.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpf_check_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpf_check_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-forecast
Version:         9.9
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $weather = maybe_unserialize( wpf_get_option( 'wp-forecast-cache' . $wpfcid ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
