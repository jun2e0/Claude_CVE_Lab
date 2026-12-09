# Vulnerability Scan Report — `header-footer-builder-for-elementor` v1.3.6

- Generated: 2026-12-09 10:54:25Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8971a11ef5986574d00d5718d7f3db04b7d1bdba83796c97e84fa3abcf446e8c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 LFI — `header-footer-template/header-footer-menu/header-footer-menu.php:152` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/header-footer-template/header-footer-menu/header-footer-menu.php
+++ b/header-footer-template/header-footer-menu/header-footer-menu.php
@@ -152 +152 @@
+    // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
     $include  = isset( $_POST['include_pages'] )   ? array_map( 'intval', (array) wp_unslash( $_POST['include_pages'] ) )   : [];
```

### 🔵 LFI — `header-footer-template/header-footer-menu/header-footer-menu.php:191` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/header-footer-template/header-footer-menu/header-footer-menu.php
+++ b/header-footer-template/header-footer-menu/header-footer-menu.php
@@ -191 +191 @@
+    // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
     $include = isset( $_POST['include_pages'] )   ? array_map( 'intval', (array) wp_unslash( $_POST['include_pages'] ) )   : [];
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hfb-recommend-turbo-addons.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hfb_dismiss_turbo_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-hfb-recommend-turbo-addons.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_dismiss_notice is [ANY-LOGGED-IN? | HIGH] with guard=hfb_turbo_notice_dismiss and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          header-footer-builder-for-elementor
Version:         1.3.6
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $include  = isset( $_POST['include_pages'] )   ? array_map( 'intval', (array) wp
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
