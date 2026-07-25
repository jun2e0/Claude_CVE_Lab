# Vulnerability Scan Report — `cookie-notice-consent` v1.6.6

- Generated: 2026-07-25 02:42:36Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `82abbf22865c67b0316e4ae2ddf716a42e984f45de930e4fc1b68d46c9dab3fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/class-cnc-admin.php:101` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-cnc-admin.php
+++ b/includes/class-cnc-admin.php
@@ -101 +101 @@
+				// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=cookie-notice-consent&tab=<?php echo $slug; ?>" class="nav-tab<?php echo $slug == $active_tab ? ' nav-tab-active' : ''; ?>"><?php echo $title; ?></a>
```

---

```
======================================
Round Summary

Target:          cookie-notice-consent
Version:         1.6.6
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=cookie-notice-consent&tab=<?php echo $slug; ?>" class="nav-tab<?p
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
