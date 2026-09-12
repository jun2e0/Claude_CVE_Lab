# Vulnerability Scan Report — `gs-youtube-gallery` v3.0.3

- Generated: 2026-09-12 09:15:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d62f94e6e279ef1a50aa50bdf74eb012c190bcbab2f1a672e04b917c3365b25b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `includes/shortcode-builder/builder.php:1611` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_shortcode_pref is [NO-GUARD | CRITICAL] with guard=wp_ajax_gsyt_get_shortcode_pref and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/shortcode-builder/builder.php:1554` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_shortcode_pref is [NO-GUARD | CRITICAL] with guard=wp_ajax_gsyt_save_shortcode_pref and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/shortcode-builder/builder.php:1532` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler _save_shortcode_pref is [ANY-LOGGED-IN? | CRITICAL] with guard=_gsyt_save_shortcode_pref_gs_ and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/shortcode-builder/builder.php:763` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_shortcode is [NO-GUARD | HIGH] with guard=wp_ajax_gsyt_update_shortcode and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/shortcode-builder/builder.php:531` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler _update_shortcode is [ANY-LOGGED-IN? | HIGH] with guard=_gsyt_update_shortcode_gs_ and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gs-youtube-gallery
Version:         3.0.3
Finding:         broken_access_control via arbitrary option NAME
Status:          axis_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      update_option( $this->option_name, $settings, 'yes' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
