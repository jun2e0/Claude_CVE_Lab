# Vulnerability Scan Report — `icon-element` v2.0.8

- Generated: 2026-07-31 15:55:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a78ae2c20bab6e84c11a8c895773afefbf7a19d7728ba77ba9b19e928bdba7f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟠 PLUGIN_INSTALL — `admin/iconelement-admin.php:753` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches activate_plugin with no sanitizer/guard on the path. Dataflow: PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/admin/iconelement-admin.php
+++ b/admin/iconelement-admin.php
@@ -753 +753 @@
+    // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
     $result = RAP_Plugin_Installer::activate_plugin( $slug );
```

### 🟢 PLUGIN_INSTALL — `admin/class-rap-plugin-installer.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [interprocedural (param $slug)]: taint reaches install_plugin

**Suggested fix (diff):**

```diff
--- a/admin/class-rap-plugin-installer.php
+++ b/admin/class-rap-plugin-installer.php
@@ -70 +70 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = $upgrader->install( $api->download_link );
```

### 🟢 PLUGIN_INSTALL — `admin/class-rap-plugin-installer.php:125` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [interprocedural (param $slug)]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/admin/class-rap-plugin-installer.php
+++ b/admin/class-rap-plugin-installer.php
@@ -125 +125 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = activate_plugin( $plugin_path );
```

---

```
======================================
Round Summary

Target:          icon-element
Version:         2.0.8
Finding:         plugin_install via activate_plugin
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $result = RAP_Plugin_Installer::activate_plugin( $slug );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
