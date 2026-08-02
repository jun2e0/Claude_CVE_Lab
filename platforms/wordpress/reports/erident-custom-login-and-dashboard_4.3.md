# Vulnerability Scan Report — `erident-custom-login-and-dashboard` v4.3

- Generated: 2026-08-02 04:40:01Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `19026ad81e60482cd97ba7522fa8014ef7444a89261c2160e370b44b72807174`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `helpers/class-import.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/helpers/class-import.php
+++ b/helpers/class-import.php
@@ -38 +38 @@
+		// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 		$settings = (array) json_decode( file_get_contents( $import_file ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `ajax/class-load-default-settings.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cldashboard_load_default_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax load_default_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ajax/class-reset-settings.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cldashboard_reset_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ajax/class-save-settings.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cldashboard_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          erident-custom-login-and-dashboard
Version:         4.3
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $settings = (array) json_decode( file_get_contents( $import_file ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
