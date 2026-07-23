# Vulnerability Scan Report — `clever-fox` v30.1

- Generated: 2026-07-23 13:00:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `119aed2ccacf6da651047fc5239460e5126f67461f26bd7bb805e58ac0e66109`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 XSS — `inc/nexcraft/cpt/cpt-main.php:68` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/nexcraft/cpt/cpt-main.php
+++ b/inc/nexcraft/cpt/cpt-main.php
@@ -68 +68 @@
+				// FIX: esc_html( $project_button_link_target )   /* or esc_attr / wp_kses_post depending on context */
 				<p> <input name="project_button_link_target" type="checkbox" <?php if(!empty($project_button_link_target)) echo "checked"; ?> > </input>
```

### 🔵 XSS — `inc/profolio/cpt/corpex-cpt-pricing.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/profolio/cpt/corpex-cpt-pricing.php
+++ b/inc/profolio/cpt/corpex-cpt-pricing.php
@@ -109 +109 @@
+				// FIX: esc_html( $plans_button_link_target )   /* or esc_attr / wp_kses_post depending on context */
 				<p> <input name="plans_button_link_target" type="checkbox" <?php if(!empty($plans_button_link_target)) echo "checked"; ?> > </input>
```

### 🔵 XSS — `inc/profolio/cpt/corpex-cpt-project.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/profolio/cpt/corpex-cpt-project.php
+++ b/inc/profolio/cpt/corpex-cpt-project.php
@@ -66 +66 @@
+				// FIX: esc_html( $project_button_link_target )   /* or esc_attr / wp_kses_post depending on context */
 				<p> <input name="project_button_link_target" type="checkbox" <?php if(!empty($project_button_link_target)) echo "checked"; ?> > </input>
```

---

```
======================================
Round Summary

Target:          clever-fox
Version:         30.1
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <p> <input name="project_button_link_target" type="checkbox" <?php if(!empty($pr
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
