# Vulnerability Scan Report — `eventon-lite` v2.5.5

- Generated: 2026-07-23 07:41:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08fbb84ae6831b2c757ac82ca6e35f215e8085c2695ede9e5098e50a3a264113`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/post_types/class-meta_boxes.php:748` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/post_types/class-meta_boxes.php
+++ b/includes/admin/post_types/class-meta_boxes.php
@@ -748 +748 @@
-				<div class='evomb_section <?php echo $mBOX['id'];?> evo_borderb evofxdrc evoh100p <?php echo $is_main ? ( $index == 1 ? 'evodfx':'evodn' ) :'';?>' id='<?php echo $mBOX['id'];?>' style=''>			
+				// FIX: esc_html( $mBOX['id'] )   /* or esc_attr / wp_kses_post depending on context */
+				<div class='evomb_section <?php echo $mBOX['id'];?> evo_borderb evofxdrc evoh100p <?php echo $is_main ? ( $index == 1 ? 'evodfx':'evodn' ) :'';?>' id='<?php echo $mBOX['id'];?>' style=''>
```

### 🟠 XSS — `includes/admin/settings/class-settings.php:114` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-settings.php
+++ b/includes/admin/settings/class-settings.php
@@ -114 +114 @@
-							echo $updated_code;	
+							// FIX: esc_html( $updated_code )   /* or esc_attr / wp_kses_post depending on context */
+							echo $updated_code;
```

### 🔵 XSS — `includes/admin/post_types/ajde_events.php:295` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post_types/ajde_events.php
+++ b/includes/admin/post_types/ajde_events.php
@@ -295 +295 @@
+					// FIX: esc_html( $_GET['mode'] )   /* or esc_attr / wp_kses_post depending on context */
 					if (isset($_GET['mode']) && $_GET['mode']=='excerpt') echo apply_filters('the_excerpt', $post->post_excerpt);
```

### ⚪ XSS — `includes/admin/post_types/class-meta_boxes.php:827` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post_types/class-meta_boxes.php
+++ b/includes/admin/post_types/class-meta_boxes.php
@@ -827 +827 @@
+			// FIX: esc_html( $closed )   /* or esc_attr / wp_kses_post depending on context */
 			<div class='evomb_header evopad5 evoposr evoboxcb evodfx evofx_dr_r evofx_ai_c evogap10 <?php echo $closed;?> <?php echo $is_main? 'snav':'';?>'>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-admin-ajax.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eventon-feature-event`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax eventon_feature_event() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/welcome.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/welcome.php
+++ b/includes/admin/welcome.php
@@ -207 +207 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php if ( $_GET['page'] == 'evo-about' ) echo 'nav-tab-active'; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'evo-about' ), 'index.php' ) ) ); ?>">
```

---

```
======================================
Round Summary

Target:          eventon-lite
Version:         2.5.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      <div class='evomb_section <?php echo $mBOX['id'];?> evo_borderb evofxdrc evoh100
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
