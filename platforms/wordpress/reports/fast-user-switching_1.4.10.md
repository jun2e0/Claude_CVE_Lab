# Vulnerability Scan Report — `fast-user-switching` v1.4.10

- Generated: 2026-08-20 05:44:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2d2b626538567e29ff82a55232aa9cdbd76227eeed44bbc852ad018be552539a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `fast-user-switching.php:253` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/fast-user-switching.php
+++ b/fast-user-switching.php
@@ -253 +253 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 				wp_redirect( $redirect_url );
```

### 🟡 XSS — `fast-user-switching.php:600` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fast-user-switching.php
+++ b/fast-user-switching.php
@@ -600 +600 @@
+// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 echo $ret;
```

### 🔵 AUTH_BYPASS — `fast-user-switching.php:204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_set_auth_cookie`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/fast-user-switching.php
+++ b/fast-user-switching.php
@@ -204 +204 @@
+			// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 			wp_set_auth_cookie($user_id, false);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `fast-user-switching.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/fast-user-switching.php
+++ b/fast-user-switching.php
@@ -233 +233 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 			wp_redirect( $redirect_url );
```

---

```
======================================
Round Summary

Target:          fast-user-switching
Version:         1.4.10
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      wp_redirect( $redirect_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
