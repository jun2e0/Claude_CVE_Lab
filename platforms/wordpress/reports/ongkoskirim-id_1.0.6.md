# Vulnerability Scan Report — `ongkoskirim-id` v1.0.6

- Generated: 2026-08-17 04:41:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5df77826cfe35425b1eca3dffb7fee6afe978a51af018db19f2a1e0b2559289`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-ongkoskirim-id-admin.php:194` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-ongkoskirim-id-admin.php
+++ b/admin/class-ongkoskirim-id-admin.php
@@ -194 +194 @@
+// FIX: esc_html( $response['msg'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response['msg'];
```

### 🟠 XSS — `admin/class-ongkoskirim-id-admin.php:208` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-ongkoskirim-id-admin.php
+++ b/admin/class-ongkoskirim-id-admin.php
@@ -208 +208 @@
+// FIX: esc_html( $response['msg'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response['msg'];
```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-ongkoskirim-id-admin.php:184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler activate_license is [NO-GUARD | CRITICAL] with guard=wp_ajax_ongkoskirim_id_activate_license and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-ongkoskirim-id-admin.php:201` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler deactivate_license is [NO-GUARD | CRITICAL] with guard=wp_ajax_ongkoskirim_id_deactivate_license and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ongkoskirim-id
Version:         1.0.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo $response['msg'];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
