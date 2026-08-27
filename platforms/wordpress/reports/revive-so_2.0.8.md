# Vulnerability Scan Report — `revive-so` v2.0.8

- Generated: 2026-08-27 04:13:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `74d582dc1a8ace8ec992a61aa6f70ca76075665d53eed4061cc13f6af43b0141`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/import/class-revive-import.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reviveso-dismiss-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/base/class-revive-rating-notice.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=reviveso_plugin_installed_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/base/class-revive-admin-settings.php:524` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in render_settings - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/base/class-revive-admin-settings.php:539` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in render_settings - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/tailwind/parts/search.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tailwind/parts/search.php
+++ b/includes/tailwind/parts/search.php
@@ -12 +12 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_attr( $_GET['page'] ); ?>">
```

### ⚫ PHP_OBJECT_INJECTION — `libraries/action-scheduler/classes/data-stores/ActionScheduler_wpPostStore.php:1048` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('action-scheduler'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          revive-so
Version:         2.0.8
Finding:         broken_access_control via authed-ajax:reviveso-dismiss-import
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_reviveso-dismiss-import -> dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
