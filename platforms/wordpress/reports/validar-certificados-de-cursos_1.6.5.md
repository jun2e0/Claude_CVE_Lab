# Vulnerability Scan Report — `validar-certificados-de-cursos` v1.6.5

- Generated: 2026-08-30 12:49:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `93cdfba9ff1b6535ca21afa8e081f44b4ddd5c97ccf07eabc291a4ce865aeb16`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `includes/class-stvc-menu.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/class-stvc-menu.php
+++ b/includes/class-stvc-menu.php
@@ -86 +86 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $resultados )   /* never interpolate raw */
         $resultados = $wpdb->get_results("SELECT * FROM $tabla_stvc_validatecertify LIMIT $offset, $registros_por_pagina");
```

### 🔶 SQL_INJECTION — `includes/class-stvc-menu.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $resultados reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/class-stvc-menu.php:462` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $resultados reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-stvc-menu.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wpdb->get_results, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-stvc-menu.php
+++ b/includes/class-stvc-menu.php
@@ -462 +462 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $resultados )   /* never interpolate raw */
         $resultados = $wpdb->get_results("SELECT * FROM $tabla_stvc_validatecertify LIMIT $offset, $registros_por_pagina");
```

### ⚫ XSS — `includes/class-stvc-menu.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-stvc-menu.php
+++ b/includes/class-stvc-menu.php
@@ -235 +235 @@
+                    // FIX: esc_html( $_POST['codigo'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input name="codigo" type="text" id="codigo" required value="<?php echo isset($_POST['codigo']) && $existe > 0 ? esc_attr($_POST['codigo']) : ''; ?>">
```

### ⚫ XSS — `includes/class-stvc-menu.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-stvc-menu.php
+++ b/includes/class-stvc-menu.php
@@ -242 +242 @@
+                    // FIX: esc_html( $_POST['nombre'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input name="nombre" type="text" id="nombre" required value="<?php echo isset($_POST['nombre']) && $existe > 0 ? esc_attr($_POST['nombre']) : ''; ?>">
```

### ⚫ XSS — `includes/class-stvc-menu.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-stvc-menu.php
+++ b/includes/class-stvc-menu.php
@@ -249 +249 @@
+                    // FIX: esc_html( $_POST['apellido'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input name="apellido" type="text" id="apellido" required value="<?php echo isset($_POST['apellido']) && $existe > 0 ? esc_attr($_POST['apellido']) : ''; ?>">
```

### ⚫ XSS — `includes/class-stvc-menu.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-stvc-menu.php
+++ b/includes/class-stvc-menu.php
@@ -256 +256 @@
+                    // FIX: esc_html( $_POST['curso'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input name="curso" type="text" id="curso" required value="<?php echo isset($_POST['curso']) && $existe > 0 ? esc_attr($_POST['curso']) : ''; ?>">
```

### ⚫ XSS — `includes/class-stvc-menu.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-stvc-menu.php
+++ b/includes/class-stvc-menu.php
@@ -263 +263 @@
+                    // FIX: esc_html( $_POST['fecha'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input name="fecha" type="date" id="fecha" required value="<?php echo isset($_POST['fecha']) && $existe > 0 ? esc_attr($_POST['fecha']) : ''; ?>">
```

---

```
======================================
Round Summary

Target:          validar-certificados-de-cursos
Version:         1.6.5
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 6
Root Cause:      $resultados = $wpdb->get_results("SELECT * FROM $tabla_stvc_validatecertify LIMI
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
