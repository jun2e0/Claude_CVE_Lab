# Vulnerability Scan Report — `ultra-addons-for-wpforms` v1.1.1

- Generated: 2026-08-23 09:48:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8e0f6a95f3c67f07eb175b0a1929eb5676eddebad9fd27d323365e5c0594e533`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 6 |
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `app/Addons/GoogleSheets/Provider/Account.php:38` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Addons/GoogleSheets/Provider/Account.php
+++ b/app/Addons/GoogleSheets/Provider/Account.php
@@ -38 +38 @@
+// FIX: wp_http_validate_url( $user_info_response ) + host allowlist before the request
 $user_info_response = wp_remote_get(
```

### ⚪ LFI — `app/Addons/Zoho/Provider/Connection.php:474` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Addons/Zoho/Provider/Connection.php
+++ b/app/Addons/Zoho/Provider/Connection.php
@@ -474 +474 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body .= file_get_contents( $file_path ) . $eol;
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Includes/PromoNotice.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_black_friday_notice_dismiss_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tf_black_friday_notice_dismiss_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Includes/PromoNotice.php:97` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uawpf_promo_side_notice_dismiss_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax uawpf_promo_side_notice_dismiss_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Includes/PromoNotice.php:112` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uawpf_dashboard_widget_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_dashboard_widget_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Addons/GoogleSheets/API/Client.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=uawpf_gs_client_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Addons/GoogleSheets/API/Client.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=uawpf_gs_client_secret, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Addons/GoogleSheets/API/Client.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=uawpf_gs_redirect_uri, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Includes/PromoNotice.php:474` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=tf_dismiss_admin_notice, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Includes/PromoNotice.php:476` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=tf_dismiss_admin_notice, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Includes/PromoNotice.php:547` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=uawpf_dismiss_post_notice, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `app/Addons/Database/ULTRAWPF_Database.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Addons/Database/ULTRAWPF_Database.php
+++ b/app/Addons/Database/ULTRAWPF_Database.php
@@ -321 +321 @@
+// FIX: json_decode($form_data) OR unserialize($form_data, ['allowed_classes' => false])
 $form_data = maybe_unserialize( $row->form_value );
```

### ⚫ DESERIALIZE — `app/Addons/Database/ULTRAWPF_Database.php:654` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Addons/Database/ULTRAWPF_Database.php
+++ b/app/Addons/Database/ULTRAWPF_Database.php
@@ -654 +654 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $fdata->form_value );
```

### ⚫ DESERIALIZE — `app/Addons/Database/ULTRAWPF_Database.php:669` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Addons/Database/ULTRAWPF_Database.php
+++ b/app/Addons/Database/ULTRAWPF_Database.php
@@ -669 +669 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $fdata->form_value );
```

---

```
======================================
Round Summary

Target:          ultra-addons-for-wpforms
Version:         1.1.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 3
Root Cause:      $user_info_response = wp_remote_get(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
