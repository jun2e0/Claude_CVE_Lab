# Vulnerability Scan Report — `seriously-simple-podcasting` v3.17.0

- Generated: 2026-09-10 04:49:51Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6887070eeb4ecd6818f89cc147a58cc59ccbb0cd65462eb73bb2ffb8794466d0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 4 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 AUTH_BYPASS — `php/classes/rest/class-rest-api-controller.php:398` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_current_user with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/php/classes/rest/class-rest-api-controller.php
+++ b/php/classes/rest/class-rest-api-controller.php
@@ -398 +398 @@
+				// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 				wp_set_current_user( $user_id );
```

### 🟢 OPTIONS_WRITE — `php/includes/ssp-functions.php:1448` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/php/includes/ssp-functions.php
+++ b/php/includes/ssp-functions.php
@@ -1448 +1448 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $option, $value );
```

### 🔵 RCE — `php/classes/controllers/class-podcast-post-types-controller.php:515` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/php/classes/controllers/class-podcast-post-types-controller.php
+++ b/php/classes/controllers/class-podcast-post-types-controller.php
@@ -515 +515 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $val ) + allowlist
 					$val = call_user_func( $field['callback'], $_POST[ $k ] );
```

### 🔶 XSS — `templates/episodes/recent-episodes.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_recorded)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/feed-podcast.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=blog_charset)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/feed/feed-no-access.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=blog_charset)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `php/classes/rest/class-rest-api-controller.php:398` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in authenticate_user_from_cookie - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          seriously-simple-podcasting
Version:         3.17.0
Finding:         auth_bypass via wp_set_current_user
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      wp_set_current_user( $user_id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
