# Vulnerability Scan Report — `mantrabrain-starter-sites` v1.1.9

- Generated: 2026-12-13 10:09:23Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9b54b7faf0e4b27528b163d12e0cbea19ceab1c76dca4c7ba6047beec258535f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🟠 PRIVILEGE_ESCALATION — `includes/importers/wordpress-importer/class-mantrabrain-wxr-importer.php:364` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/includes/importers/wordpress-importer/class-mantrabrain-wxr-importer.php
+++ b/includes/importers/wordpress-importer/class-mantrabrain-wxr-importer.php
@@ -364 +364 @@
+                    // FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
                     $user_id = wp_insert_user($user_data);
```

### 🟠 XSS — `includes/importers/wordpress-importer/class-mantrabrain-wxr-importer.php:374` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/importers/wordpress-importer/class-mantrabrain-wxr-importer.php
+++ b/includes/importers/wordpress-importer/class-mantrabrain-wxr-importer.php
@@ -374 +374 @@
+                        // FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
                         echo ' ' . $user_id->get_error_message();
```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-mantrabrain-admin-notices.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-mantrabrain-demo-importer.php:902` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_elementor_data, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-mantrabrain-demo-importer.php:1060` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=panels_data, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/functions.php:28` (medium confidence)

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

Target:          mantrabrain-starter-sites
Version:         1.1.9
Finding:         privilege_escalation via wp_insert_user_role
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $user_id = wp_insert_user($user_data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
