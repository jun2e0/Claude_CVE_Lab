# Vulnerability Scan Report — `otter-blocks` v3.2.1

- Generated: 2026-07-24 17:23:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0997343d61dccf1dd42b9d5ea13e53c5d22640cbda4251971511c3e0723adc29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟢 LFI — `inc/server/class-dynamic-content-server.php:264` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/inc/server/class-dynamic-content-server.php
+++ b/inc/server/class-dynamic-content-server.php
@@ -264 +264 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile( $path ); //phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_read_readfile
```

### 🟢 LFI — `inc/server/class-dynamic-content-server.php:274` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/inc/server/class-dynamic-content-server.php
+++ b/inc/server/class-dynamic-content-server.php
@@ -274 +274 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile( $path ); //phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_read_readfile
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-blocks-animation.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:otter_animation_dismiss_welcome_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_welcome_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-pro.php:195` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_otter_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_dashboard_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/plugins/class-limited-offers.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_themeisle_event_notice_otter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax disable_notification_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          otter-blocks
Version:         3.2.1
Finding:         lfi via readfile
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      readfile( $path ); //phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
