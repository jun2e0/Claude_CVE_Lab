# Vulnerability Scan Report — `animation-builder` v5.1.2

- Generated: 2026-09-15 10:22:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d35779f2d6d7683927a227c3ba03f3d80c9cd88e2017342e3fa99ca3ad674051`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `functions/anibu_save_animation.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/anibu_save_animation.php
+++ b/functions/anibu_save_animation.php
@@ -97 +97 @@
+// FIX: esc_html( $animations )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($animations);
```

### ⚫ XSS — `functions/anibu_save_animation.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/anibu_save_animation.php
+++ b/functions/anibu_save_animation.php
@@ -125 +125 @@
+// FIX: esc_html( $animations )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($animations);
```

### ⚫ OPEN_REDIRECT — `includes/setup.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup.php
+++ b/includes/setup.php
@@ -97 +97 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect(home_url('/').'?animation_builder=true&referrer='.$_SERVER['REQUEST_URI']);
```

---

```
======================================
Round Summary

Target:          animation-builder
Version:         5.1.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
