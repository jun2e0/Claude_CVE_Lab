# Vulnerability Scan Report — `custom-order-statuses-woocommerce` v3.0.1

- Generated: 2026-08-18 11:18:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `54f270a50e4cc1ea2ffa671c4d71485e362d51fd83ddb8eb1dd5314af1784107`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 6 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/api/class-api-rules.php:210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api/class-api-rules.php
+++ b/includes/api/class-api-rules.php
@@ -210 +210 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION_KEY, $rules, false );
```

### 🟢 OPTIONS_WRITE — `includes/api/class-api-settings.php:185` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api/class-api-settings.php
+++ b/includes/api/class-api-settings.php
@@ -185 +185 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION_KEY, $settings, false );
```

### 🔵 OPTIONS_WRITE — `includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php:233` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php
+++ b/includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php
@@ -233 +233 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $this->plugin_short_name . '_allow_tracking', isset( $_GET[ $this->plugin_short_name . '_tracker_optin' ] ) ? 'yes' : 'no' ); // phpcs:ignore
```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-cpt.php:159` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=status_slug, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-custom-order-status.php:646` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=alg_wpcodefactory_helper_plugins, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php:233` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_allow_tracking, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/admin/class-migration.php:166` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in migrate_emails - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/admin/class-migration.php:210` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in migrate_admin_email - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/admin/class-migration.php:254` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in migrate_sms - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          custom-order-statuses-woocommerce
Version:         3.0.1
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      update_option( self::OPTION_KEY, $rules, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
