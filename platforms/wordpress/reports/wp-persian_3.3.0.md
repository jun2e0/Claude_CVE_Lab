# Vulnerability Scan Report — `wp-persian` v3.3.0

- Generated: 2026-07-23 08:06:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `df82e62cd9ad7ea7d26106f6117e76db3e8482c2eda11dcbbd2d117a8f2d2f4a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-wpp-options.php:637` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wpp-options.php
+++ b/includes/class-wpp-options.php
@@ -637 +637 @@
+				   // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 				   class="nav-tab <?php echo $active_tab == 'frontpage' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Frontpage', 'wp-persian' ); ?></a>
```

### 🟠 XSS — `includes/class-wpp-options.php:639` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wpp-options.php
+++ b/includes/class-wpp-options.php
@@ -639 +639 @@
+				   // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 				   class="nav-tab <?php echo $active_tab == 'adminpanel' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Adminpanel', 'wp-persian' ); ?></a>
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-wpp-options.php:642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wpp-options.php
+++ b/includes/class-wpp-options.php
@@ -642 +642 @@
+                   // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                    class="nav-tab <?php echo $active_tab == 'plugins' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Plugins', 'wp-persian' ); ?></a>
```

---

```
======================================
Round Summary

Target:          wp-persian
Version:         3.3.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      class="nav-tab <?php echo $active_tab == 'frontpage' ? 'nav-tab-active' : ''; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
