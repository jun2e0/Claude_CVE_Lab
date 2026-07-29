# Vulnerability Scan Report — `google-analytics-dashboard-for-wp` v10.1.1

- Generated: 2026-07-29 03:21:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32c3bcd34cbcc2c313cac503f7519547c21f08c5424ccf025fca51ab32167067`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 8 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/admin/ai-charlie-ajax.php:194` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-charlie-ajax.php
+++ b/includes/admin/ai-charlie-ajax.php
@@ -194 +194 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $row->cache_value );
```

### 🟡 XSS — `includes/frontend/frontend.php:586` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/frontend.php
+++ b/includes/frontend/frontend.php
@@ -586 +586 @@
+// FIX: esc_html( $filtered_options )   /* or esc_attr / wp_kses_post depending on context */
 printf( "var ExactMetricsExcludeQuery = %s;\n", wp_json_encode( $filtered_options ) );
```

### 🔵 LFI — `includes/admin/routes.php:1106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/routes.php
+++ b/includes/admin/routes.php
@@ -1106 +1106 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file = file_get_contents( $import_file['tmp_name'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/connect.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:exactmetrics_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/includes/admin/dashboard-widget.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exactmetrics_save_widget_state`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_widget_state() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/includes/admin/dashboard-widget.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exactmetrics_mark_notice_closed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mark_notice_closed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/includes/admin/helpers.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exactmetrics_hide_floatbar`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax exactmetrics_mark_floatbar_hidden() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/includes/admin/helpers.php:281` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exactmetrics_hide_admin_menu_tooltip`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax exactmetrics_mark_admin_menu_tooltip_hidden() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/api-auth.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:onboarding_exactmetrics_maybe_authenticate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler onboarding_maybe_authenticate() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/routes.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exactmetrics_vue_update_included_metrics`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_included_metrics() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/routes.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exactmetrics_vue_get_user_included_metrics`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_user_included_metrics() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          google-analytics-dashboard-for-wp
Version:         10.1.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      $data = maybe_unserialize( $row->cache_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
