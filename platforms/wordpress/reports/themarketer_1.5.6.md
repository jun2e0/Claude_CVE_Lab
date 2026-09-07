# Vulnerability Scan Report — `themarketer` v1.5.6

- Generated: 2026-09-07 06:17:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `89e675d4aee9f137385c5c3787201a18ef29b4b42f258a6e6779ec1a020070c3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `Tracker/Config.php:522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/Tracker/Config.php
+++ b/Tracker/Config.php
@@ -522 +522 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option(Config::configNames[$name], $value);
```

### ⚫ OPTIONS_WRITE — `Tracker/Config.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Tracker/Config.php
+++ b/Tracker/Config.php
@@ -596 +596 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             delete_option($value);
```

### ⚫ PHP_OBJECT_INJECTION — `Tracker/Front.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_mktr_optin_subscribe, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `Tracker/Front.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_mktr_optin_subscribe, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          themarketer
Version:         1.5.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
