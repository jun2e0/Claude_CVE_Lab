# Vulnerability Scan Report — `otys-jobs-apply` v2.0.89

- Generated: 2026-09-17 12:04:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `50f7658d0f5bf34f31a56fc951508f0717489cb2a14cbf0e32cb956b7ce0a7a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🧭 sweep_review | 5 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `app/Controllers/Shortcodes/AuthController.php:164` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `assert`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches assert

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Shortcodes/AuthController.php
+++ b/app/Controllers/Shortcodes/AuthController.php
@@ -164 +164 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $user ) + allowlist
 assert ($user instanceof AuthUser);
```

### 🟢 OPEN_REDIRECT — `app/Controllers/Shortcodes/VacanciesSearchController.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Shortcodes/VacanciesSearchController.php
+++ b/app/Controllers/Shortcodes/VacanciesSearchController.php
@@ -103 +103 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect($url);
```

### 🟢 RCE — `app/Includes/Core/Routes.php:360` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $route)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/app/Includes/Core/Routes.php
+++ b/app/Includes/Core/Routes.php
@@ -360 +360 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $route['initCallback'] ) + allowlist
 call_user_func([$route['initCallback'][0], $route['initCallback'][1]]);
```

### 🔶 SQL_INJECTION — `app/Includes/Core/Cache.php:402` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $transients reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `app/views/admin/wp-settings-api/cb-image.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=option_name)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\Shortcodes\AbstractInteractionsController.php:133` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST otys/v1 /apply -> restPost`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST otys/v1 /apply reaches restPost() with NO authorization guard, and that path touches login() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\VacanciesDetailController.php:240` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST otys/v1 /vacancy/analytics -> track`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST otys/v1 /vacancy/analytics reaches track() with NO authorization guard, and that path touches post() -> getSession() -> login() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\Shortcodes\AbstractInteractionsController.php:133` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST otys/v1 /login -> restPost`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST otys/v1 /login reaches restPost() with NO authorization guard, and that path touches login() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\Shortcodes\AbstractInteractionsController.php:133` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST otys/v1 /forgotpassword -> restPost`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST otys/v1 /forgotpassword reaches restPost() with NO authorization guard, and that path touches login() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\Shortcodes\AbstractInteractionsController.php:133` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST otys/v1 /interactions -> restPost`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST otys/v1 /interactions reaches restPost() with NO authorization guard, and that path touches login() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `app/Controllers/AuthController.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/app/Controllers/AuthController.php
+++ b/app/Controllers/AuthController.php
@@ -26 +26 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['redirect'], home_url() ) )
             wp_redirect($_GET['redirect']);
```

### ⚫ LFI — `app/Controllers/WebhooksController.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Controllers/WebhooksController.php
+++ b/app/Controllers/WebhooksController.php
@@ -33 +33 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = file_get_contents('php://input');
```

### ⚫ XSS — `app/views/vacancies/vacancies-list.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/views/vacancies/vacancies-list.php
+++ b/app/views/vacancies/vacancies-list.php
@@ -62 +62 @@
+            // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
             <p><a href="<?php echo strtok(esc_url($_SERVER["REQUEST_URI"]),'?') ?>"><?php _e('Remove all filters', 'otys-jobs-apply') ?></a>
```

---

```
======================================
Round Summary

Target:          otys-jobs-apply
Version:         2.0.89
Finding:         rce via assert
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 3
Root Cause:      assert ($user instanceof AuthUser);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
