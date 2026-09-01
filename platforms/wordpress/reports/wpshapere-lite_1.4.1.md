# Vulnerability Scan Report — `wpshapere-lite` v1.4.1

- Generated: 2026-09-01 05:24:12Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `52c07a55081620b0b1f3278b2764ffbab1e0c1bc0b76a8a4ffc2c3e2ba2cd6d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `includes/wpshapere.class.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/wpshapere.class.php
+++ b/includes/wpshapere.class.php
@@ -367 +367 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($option, $data);
```

### ⚫ DESERIALIZE — `includes/wps-impexp.class.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wps-impexp.class.php
+++ b/includes/wps-impexp.class.php
@@ -92 +92 @@
+                    // FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
                     $data = unserialize($import_data); //to avoid double serialization
```

---

```
======================================
Round Summary

Target:          wpshapere-lite
Version:         1.4.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
