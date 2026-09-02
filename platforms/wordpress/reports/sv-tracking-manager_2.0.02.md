# Vulnerability Scan Report — `sv-tracking-manager` v2.0.02

- Generated: 2026-09-02 05:52:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b298c7116872d3157d2008dde53442609694d66664e2ac976f265196ac7f415`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/core_plugin/core/core.php:141` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/core_plugin/core/core.php
+++ b/lib/core_plugin/core/core.php
@@ -141 +141 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 include( $path );
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/core_plugin/core/core.php:446` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sv_core_expert_mode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_expert_mode() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/core_plugin/core/core.php:450` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sv_ajax_settings_save_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_settings_save_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/core_plugin/core/settings/modules/setting_upload/setting_upload.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in field_single (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/core_plugin/core/settings/modules/setting_upload/setting_upload.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in field_group (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `lib/core_plugin/core/scripts/scripts.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/core_plugin/core/scripts/scripts.php
+++ b/lib/core_plugin/core/scripts/scripts.php
@@ -158 +158 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		wp_redirect( $_SERVER['HTTP_REFERER'] );
```

---

```
======================================
Round Summary

Target:          sv-tracking-manager
Version:         2.0.02
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      include( $path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
