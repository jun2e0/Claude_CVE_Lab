# Vulnerability Scan Report — `analogwp-templates` v2.6.6

- Generated: 2026-09-01 06:06:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27eef5a535f976f729fb95fee45ea93248b285d4eb98b28e2181d87d60afc376`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `inc/Utils.php:779` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/Utils.php
+++ b/inc/Utils.php
@@ -779 +779 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 \update_option( $elementor_kit_key, $id );
```

### 🔶 PHP_OBJECT_INJECTION — `inc/api/class-local.php:296` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/upgrade-functions.php:239` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_elementor_page_settings, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `inc/api/class-local.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/api/class-local.php
+++ b/inc/api/class-local.php
@@ -247 +247 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 return new WP_REST_Response( wp_json_encode( maybe_unserialize( $data ) ), 200 );
```

---

```
======================================
Round Summary

Target:          analogwp-templates
Version:         2.6.6
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      \update_option( $elementor_kit_key, $id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
