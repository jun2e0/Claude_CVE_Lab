# Vulnerability Scan Report — `asesor-cookies-para-la-ley-en-espana` v1.0.46

- Generated: 2026-08-12 02:24:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `430408c1b544c886e6a55ada369ff526666fd564b35d89895a0e1e83527d7570`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `lib/plugin.php:786` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/plugin.php
+++ b/lib/plugin.php
@@ -786 +786 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( self::OPTION_AUDIT_ENABLED, '1' === sanitize_text_field( wp_unslash( $_POST['audit_enabled'] ) ) ? '1' : '0', false );
```

### 🟢 OPTIONS_WRITE — `lib/plugin.php:75` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $valor)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/plugin.php
+++ b/lib/plugin.php
@@ -75 +75 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'cdp_cookies_' . $nombre, $valor );
```

---

```
======================================
Round Summary

Target:          asesor-cookies-para-la-ley-en-espana
Version:         1.0.46
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( self::OPTION_AUDIT_ENABLED, '1' === sanitize_text_field( wp_unsla
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
