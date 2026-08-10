# Vulnerability Scan Report — `pluginception` v1.3

- Generated: 2026-08-10 11:27:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6422393c50b95c39c69f0e0941231c90a8ab68680cb6385f6ca99104368eee85`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 PLUGIN_INSTALL — `pluginception.php:165` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches activate_plugin, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/pluginception.php
+++ b/pluginception.php
@@ -165 +165 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	if ( null !== activate_plugin( $plugslug, '', false, true ) ) {
```

## Cross-verified false positives

### ⚫ XSS — `pluginception.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pluginception.php
+++ b/pluginception.php
@@ -173 +173 @@
+	// FIX: esc_html( $plugeditor )   /* or esc_attr / wp_kses_post depending on context */
 	window.location = "<?php echo esc_url_raw( $plugeditor ); ?>"
```

---

```
======================================
Round Summary

Target:          pluginception
Version:         1.3
Finding:         plugin_install via activate_plugin
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      if ( null !== activate_plugin( $plugslug, '', false, true ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
