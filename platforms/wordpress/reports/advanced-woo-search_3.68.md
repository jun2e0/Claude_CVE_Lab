# Vulnerability Scan Report — `advanced-woo-search` v3.68

- Generated: 2026-07-30 08:21:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `50378ebdd3e0d2fc9b359ab701093437d8af640930d3250d131a8b13289dc39d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/admin/class-aws-admin-notices.php:243` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-aws-admin-notices.php
+++ b/includes/admin/class-aws-admin-notices.php
@@ -243 +243 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'aws_hide_int_notices', $option, false );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-aws-admin-ajax.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aws-indexEnable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax index_enable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-aws-admin-ajax.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aws-indexDisabled`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax index_disabled() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-aws-admin-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aws-hideWelcomeNotice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_welcome_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-aws-integrations.php:2484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aws-integrations.php
+++ b/includes/class-aws-integrations.php
@@ -2484 +2484 @@
+                                // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
                                 var s = encodeURIComponent( '<?php echo esc_attr( $_GET['s'] ); ?>' );
```

---

```
======================================
Round Summary

Target:          advanced-woo-search
Version:         3.68
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      update_option( 'aws_hide_int_notices', $option, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
