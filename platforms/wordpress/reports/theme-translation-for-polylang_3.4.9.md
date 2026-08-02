# Vulnerability Scan Report — `theme-translation-for-polylang` v3.4.9

- Generated: 2026-08-02 07:19:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9bfdc041fb037a7ca4d88940bcf265b77b4acbc942eb345ff3c240faacbb0f38`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `theme-translation-for-polylang.php:337` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches add_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/theme-translation-for-polylang.php
+++ b/theme-translation-for-polylang.php
@@ -337 +337 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			if (!add_option(Polylang_Theme_Translation::SETTINGS_FORCE_TRANSLATE_ADMIN_DASHBOARD, (int) $forceTrans)) {
```

### 🔵 OPTIONS_WRITE — `theme-translation-for-polylang.php:338` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/theme-translation-for-polylang.php
+++ b/theme-translation-for-polylang.php
@@ -338 +338 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option(Polylang_Theme_Translation::SETTINGS_FORCE_TRANSLATE_ADMIN_DASHBOARD, (int) $forceTrans);
```

---

```
======================================
Round Summary

Target:          theme-translation-for-polylang
Version:         3.4.9
Finding:         options_write via add_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if (!add_option(Polylang_Theme_Translation::SETTINGS_FORCE_TRANSLATE_ADMIN_DASHB
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
