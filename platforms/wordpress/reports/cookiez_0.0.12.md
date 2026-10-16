# Vulnerability Scan Report — `cookiez` v0.0.12

- Generated: 2026-10-16 09:28:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ffcdc446c0c0b7849ae26825853e72fa27f59f9d4891afb9052f4dc49f6037d1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `modules/settings/classes/settings.php:43` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/settings/classes/settings.php
+++ b/modules/settings/classes/settings.php
@@ -43 +43 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $option_name, $value, false );
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/core/components/pointers.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cookiez_pointer_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointers() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/services/webhook-token.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/utils/notice-base.php:124` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cookiez
Version:         0.0.12
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      return update_option( $option_name, $value, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
