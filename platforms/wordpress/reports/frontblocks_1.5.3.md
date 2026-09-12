# Vulnerability Scan Report — `frontblocks` v1.5.3

- Generated: 2026-09-12 11:22:11Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `95facb67ee2d3e80e6deca4d6b8b15e8ceca52d90cc542b0893985dd4430f43c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 AUTH_BYPASS — `includes/GoogleSignIn/GoogleSignIn.php:164` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/includes/GoogleSignIn/GoogleSignIn.php
+++ b/includes/GoogleSignIn/GoogleSignIn.php
@@ -164 +164 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_current_user( $user_id );
```

### 🔶 AUTH_BYPASS — `includes/GoogleSignIn/GoogleSignIn.php:164` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from REST-PARAM in handle_signin - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/GoogleSignIn/GoogleSignIn.php:165` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from REST-PARAM in handle_signin - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\GoogleSignIn\GoogleSignIn.php:139` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST frontblocks/v1 /google-signin -> handle_signin`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST frontblocks/v1 /google-signin reaches handle_signin() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/GoogleSignIn/Settings.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/GoogleSignIn/Settings.php
+++ b/includes/GoogleSignIn/Settings.php
@@ -161 +161 @@
+			// FIX: esc_html( $_GET['gsi-error'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="tw:mb-4 tw:p-3 tw:rounded-lg tw:bg-red-50 tw:border tw:border-red-200 tw:text-sm tw:text-red-700">' . esc_html( sanitize_text_field( wp_unslash( $_GET['gsi-error'] ) ) ) . '</div>'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

---

```
======================================
Round Summary

Target:          frontblocks
Version:         1.5.3
Finding:         auth_bypass via wp_set_current_user
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      wp_set_current_user( $user_id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
