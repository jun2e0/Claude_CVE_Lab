# Vulnerability Scan Report — `libro-de-reclamaciones-y-quejas` v1.2

- Generated: 2026-08-19 14:52:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1607bf1e78d9f497d7ede413bcc34c86efd11b2afcf01b695925cc357da4c0e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `libro_admin.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/libro_admin.php
+++ b/libro_admin.php
@@ -183 +183 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('libro_setting_page', sanitize_text_field($_POST["page_libro"]));
```

### 🟠 OPTIONS_WRITE — `libro_admin.php:184` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/libro_admin.php
+++ b/libro_admin.php
@@ -184 +184 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('libro_setting_url', sanitize_text_field($_POST["url_libro"]));
```

### 🔵 XSS — `libro_admin.php:263` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/libro_admin.php
+++ b/libro_admin.php
@@ -263 +263 @@
+                // FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=libro_settings" class="nav-tab <?php echo (empty($_REQUEST['tab']) || $_REQUEST['tab'] == "home") ? "nav-tab-active" : ""; ?>"><?php _e('Lista', 'rt-libro') ?></a>
```

### 🔵 XSS — `libro_admin.php:264` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/libro_admin.php
+++ b/libro_admin.php
@@ -264 +264 @@
+                // FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=libro_settings&tab=setting" class="nav-tab <?php echo (isset($_REQUEST['tab']) && $_REQUEST['tab'] == "setting") ? "nav-tab-active" : ""; ?>"><?php _e('Configuración', 'rt-libro') ?></a>
```

### 🟣 BROKEN_ACCESS_CONTROL — `rt-libro-reclamaciones.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rt_libro_load_provincias_front`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'rt_libro_load_provincias_front' -> rt_libro_load_provincias_front() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `rt-libro-reclamaciones.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rt_libro_load_distrito_front`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'rt_libro_load_distrito_front' -> rt_libro_load_distrito_front() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `libro_admin.php:183` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=libro_setting_page, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `libro_admin.php:184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=libro_setting_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          libro-de-reclamaciones-y-quejas
Version:         1.2
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      update_option('libro_setting_page', sanitize_text_field($_POST["page_libro"]));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
