# Vulnerability Scan Report — `disqus-conditional-load` v11.1.2

- Generated: 2026-09-03 07:54:01Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c6d0543ddce9094502e2da294656a87652a56c9b702a57190fc946ed39e6baac`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/views/admin-display.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin-display.php
+++ b/admin/views/admin-display.php
@@ -28 +28 @@
+		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="?page=dcl-settings" class="nav-tab <?php echo 'general' === $tab ? 'nav-tab-active' : ''; ?>"><span class="dashicons dashicons-admin-generic"></span> <?php _e( 'Settings', 'disqus-conditional-load' ); ?></a>
```

### ⚪ XSS — `admin/views/admin-display.php:29` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin-display.php
+++ b/admin/views/admin-display.php
@@ -29 +29 @@
+		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="?page=dcl-settings&tab=pro" class="nav-tab <?php echo 'pro' === $tab ? 'nav-tab-active' : ''; ?>"><span class="dashicons dashicons-palmtree"></span> <?php _e( 'Pro & Info', 'disqus-conditional-load' ); ?></a>
```

### 🔶 XSS — `admin/views/admin-display.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin-display.php:29` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          disqus-conditional-load
Version:         11.1.2
Finding:         xss via echo
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=dcl-settings" class="nav-tab <?php echo 'general' === $tab ? 'nav
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
