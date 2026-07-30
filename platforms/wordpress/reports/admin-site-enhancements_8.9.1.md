# Vulnerability Scan Report — `admin-site-enhancements` v8.9.1

- Generated: 2026-07-30 10:25:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60ea333a537331d032fa2631d02d0c31213b27fecfefa25e3db20bedd4e2c109`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `classes/class-admin-menu-organizer.php:527` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-admin-menu-organizer.php
+++ b/classes/class-admin-menu-organizer.php
@@ -527 +527 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = update_option( ASENHA_SLUG_U . '_extra', $options_extra, true );
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `classes/class-content-duplication.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-content-duplication.php
+++ b/classes/class-content-duplication.php
@@ -180 +180 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 update_post_meta( $new_post_id, $meta_key, wp_slash( maybe_unserialize( $meta_value ) ) );
```

### ⚫ XSS — `classes/class-svg-upload.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-svg-upload.php
+++ b/classes/class-svg-upload.php
@@ -268 +268 @@
+            // FIX: esc_html( $attachment_id )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_url( wp_get_attachment_url( $attachment_id ) );
```

### ⚫ XSS — `includes/password-protected-login.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/password-protected-login.php
+++ b/includes/password-protected-login.php
@@ -92 +92 @@
+// FIX: esc_html( $_REQUEST['source'] )   /* or esc_attr / wp_kses_post depending on context */
 echo esc_attr( ( !empty( $_REQUEST['source'] ) ? $_REQUEST['source'] : '' ) );
```

---

```
======================================
Round Summary

Target:          admin-site-enhancements
Version:         8.9.1
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      $updated = update_option( ASENHA_SLUG_U . '_extra', $options_extra, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
