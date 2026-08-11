# Vulnerability Scan Report — `travelpayouts` v1.2.3

- Generated: 2026-08-11 05:09:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1b5e83ce86635905b3fd66139f906facd766d3cf628ae57e47e01dd3de7ced33`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🔵 XSS — `src/admin/AdminHooks.php:480` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/admin/AdminHooks.php
+++ b/src/admin/AdminHooks.php
@@ -480 +480 @@
+            // FIX: esc_html( $_POST['_wp_http_referer'] )   /* or esc_attr / wp_kses_post depending on context */
             exit(wp_redirect($_POST['_wp_http_referer']));
```

## Cross-verified false positives

### ⚫ LFI — `src/components/Controller.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/components/Controller.php
+++ b/src/components/Controller.php
@@ -21 +21 @@
+            // FIX: use an allowlist; validate_file($jsonData) and restrict to a known base dir
             $jsonData = file_get_contents('php://input');
```

### ⚫ LFI — `src/components/web/Request.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/components/web/Request.php
+++ b/src/components/web/Request.php
@@ -35 +35 @@
+                // FIX: use an allowlist; validate_file($jsonData) and restrict to a known base dir
                 $jsonData = file_get_contents('php://input');
```

### ⚫ OPEN_REDIRECT — `src/admin/AdminHooks.php:480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/admin/AdminHooks.php
+++ b/src/admin/AdminHooks.php
@@ -480 +480 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_POST['_wp_http_referer'], home_url() ) )
             exit(wp_redirect($_POST['_wp_http_referer']));
```

### ⚫ BROKEN_ACCESS_CONTROL — `redux-core/inc/classes/class-travelpayouts-admin-notices.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:Redux_Travelpayouts_hide_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `redux-core/inc/classes/class-travelpayouts-admin-notices.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=ignore_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `redux-core/inc/classes/class-travelpayouts-ajax-typography.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. axis nonce: handler google_fonts_update is [NO-GUARD | HIGH] with guard=wp_ajax_Redux_Travelpayouts_update_google_fonts and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          travelpayouts
Version:         1.2.3
Finding:         xss via die/exit
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 6
Root Cause:      exit(wp_redirect($_POST['_wp_http_referer']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
