# Vulnerability Scan Report — `orbisius-child-theme-creator` v1.5.6

- Generated: 2026-08-02 12:29:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c450771bfe2b30c657355daeafa4635fad4068d835b3b8687c521763c29384c2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 PLUGIN_INSTALL — `orbisius-child-theme-creator.php:154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `switch_theme`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches switch_theme

**Suggested fix (diff):**

```diff
--- a/orbisius-child-theme-creator.php
+++ b/orbisius-child-theme-creator.php
@@ -154 +154 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 switch_theme( $theme->get_stylesheet() );
```

### 🟢 LFI — `orbisius-child-theme-creator.php:2822` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/orbisius-child-theme-creator.php
+++ b/orbisius-child-theme-creator.php
@@ -2822 +2822 @@
+// FIX: use an allowlist; validate_file($status_rec['msg']) and restrict to a known base dir
 $status_rec['msg'] = "Couldn't send email but was able to create zip file(s). Download it/them from the link(s) below.";
```

---

```
======================================
Round Summary

Target:          orbisius-child-theme-creator
Version:         1.5.6
Finding:         plugin_install via switch_theme
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      switch_theme( $theme->get_stylesheet() );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
