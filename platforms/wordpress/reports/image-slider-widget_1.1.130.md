# Vulnerability Scan Report — `image-slider-widget` v1.1.130

- Generated: 2026-10-06 11:20:36Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac29397ae506f2d529a6ed7261181b2c1e64f758a7dee0b4fdf28073c673619d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/ewic-functions.php:170` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewic_ajax_autoupdt`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ewic_ajax_autoupdt() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/ewic-functions.php:322` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewic_enable_auto_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ewic_enable_auto_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `inc/functions/ewic-functions.php:426` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/functions/ewic-functions.php
+++ b/inc/functions/ewic-functions.php
@@ -426 +426 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta( $new_post_id, $key, maybe_unserialize( $value ) );
```

### ⚫ XSS — `easy-slider-widget-lite.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-slider-widget-lite.php
+++ b/easy-slider-widget-lite.php
@@ -318 +318 @@
+            // FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
             echo '<a class="ewic_tooltips" alt="Edit Slider" href="'.get_edit_post_link( $post_id ).'"><span class="dashicons dashicons-edit ewic_actions"></span></a>'.( current_user_can( 'edit_posts' ) ? '<a class="ewic_tooltips" alt="Duplicate Slider" href="'.admin_url( 'admin-ajax.php?action=ewic_duplicate_slider&amp;post='.esc_attr( $post_id ).'&amp;nonce='.wp_create_nonce( 'ewic-duplicate-nonce' ).'"><span class="dashicons dashicons-admin-page ewic_actions"></span></a>' ) : '' ).'<a style="cursor:pointer;" class="ewic_tooltips" alt="Preview" onClick="alert(\'This feature only available in Pro Version.\')"><span class="dashicons dashicons-desktop ewic_actions"></span></a><a class="ewic_tooltips delsliders" alt="Delete Slider" href="'.( isset( $_GET['post_status'] ) && $_GET['post_status'] == 'trash' ? get_delete_post_link( $post_id, '', true ) : get_delete_post_link( $post_id ) ).'"><span class="dashicons dashicons-trash ewic_actions"></span></a>';
```

---

```
======================================
Round Summary

Target:          image-slider-widget
Version:         1.1.130
Finding:         broken_access_control via authed-ajax:ewic_ajax_autoupdt
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_ewic_ajax_autoupdt -> ewic_ajax_autoupdt()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
