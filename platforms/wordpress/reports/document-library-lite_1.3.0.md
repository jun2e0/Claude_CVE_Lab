# Vulnerability Scan Report — `document-library-lite` v1.3.0

- Generated: 2026-09-01 06:04:11Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `982623bd99f56298b2f42900b33bea804ae1acdb3ad5ff590c99bcaa32a3f554`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 AUTH_BYPASS — `dependencies/barn2/setup-wizard/src/Api.php:114` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_current_user with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/dependencies/barn2/setup-wizard/src/Api.php
+++ b/dependencies/barn2/setup-wizard/src/Api.php
@@ -114 +114 @@
+                // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
                 \wp_set_current_user($user_id);
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Review_Notice.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dlw_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax maybe_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `dependencies/barn2/setup-wizard/src/Api.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in maybe_authenticate_from_cookie - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `dependencies/barn2/barn2-lib/src/Plugin/License/Admin/License_Notices.php:196` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_dismiss_notice is [NO-GUARD | CRITICAL] with guard=wp_ajax_barn2_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          document-library-lite
Version:         1.3.0
Finding:         auth_bypass via wp_set_current_user
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      \wp_set_current_user($user_id);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
