# Vulnerability Scan Report — `smart-maintenance-mode` v1.5.3

- Generated: 2026-07-25 02:43:02Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `ba787c4be3ceae9e0c501224a55b3d4124c63e825186096a1a679689f263f037`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 11 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🔵 XSS — `smart-maintenance-mode.php:707` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -707 +707 @@
+            	// FIX: esc_html( $disable_smm )   /* or esc_attr / wp_kses_post depending on context */
             	<input type="radio" <?php if(empty($disable_smm) || @$_POST['disable_smm'] == 0) echo 'checked="checked"'; ?> name="disable_smm" value="0"/> Enabled &nbsp; &nbsp;
```

### 🔵 XSS — `smart-maintenance-mode.php:708` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -708 +708 @@
+                // FIX: esc_html( $disable_smm )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="radio" <?php if(!empty($disable_smm) || @$_POST['disable_smm'] == 1) echo 'checked="checked"'; ?> name="disable_smm" value="1" /> Disabled
```

### 🔵 XSS — `smart-maintenance-mode.php:753` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -753 +753 @@
+							// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.(date('Y') + $i).'" '.(($smm_countdown['year'] == (date('Y') + $i)) || ($_POST['smm_countdown_year'] == (date('Y') + $i)) ? 'selected="selected"' : '').'>'.(date('Y') + $i).'</option>';
```

### 🔵 XSS — `smart-maintenance-mode.php:762` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -762 +762 @@
+							// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.(strlen($i) < 2 ? '0'.$i : $i).'" '.(($smm_countdown['month'] == $i) || ($_POST['smm_countdown_month'] == $i) ? 'selected="selected"' : '').'>'.(strlen($i) < 2 ? '0'.$i : $i).'</option>';
```

### 🔵 XSS — `smart-maintenance-mode.php:771` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -771 +771 @@
+							// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.(strlen($i) < 2 ? '0'.$i : $i).'" '.(($smm_countdown['day'] == $i) || ($_POST['smm_countdown_day'] == $i) ? 'selected="selected"' : '').'>'.(strlen($i) < 2 ? '0'.$i : $i).'</option>';
```

### 🔵 XSS — `smart-maintenance-mode.php:780` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -780 +780 @@
+							// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.(strlen($i) < 2 ? '0'.$i : $i).'" '.(($smm_countdown['hour'] == $i) || ($_POST['smm_countdown_hour'] == $i) ? 'selected="selected"' : '').'>'.(strlen($i) < 2 ? '0'.$i : $i).'</option>';
```

### 🔵 XSS — `smart-maintenance-mode.php:789` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -789 +789 @@
+							// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.(strlen($i) < 2 ? '0'.$i : $i).'" '.(($smm_countdown['minute'] == $i) || ($_POST['smm_countdown_minute'] == $i) ? 'selected="selected"' : '').'>'.(strlen($i) < 2 ? '0'.$i : $i).'</option>';
```

### 🔵 XSS — `smart-maintenance-mode.php:798` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -798 +798 @@
+							// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.(strlen($i) < 2 ? '0'.$i : $i).'" '.(($smm_countdown['second'] == $i) || ($_POST['smm_countdown_second'] == $i) ? 'selected="selected"' : '').'>'.(strlen($i) < 2 ? '0'.$i : $i).'</option>';
```

### 🔵 XSS — `smart-maintenance-mode.php:868` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -868 +868 @@
+			  // FIX: esc_html( $_POST['start_ip'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="text" size="25" value="<?php echo((isset($_POST['start_ip']) ? trim($_POST['start_ip']) : '')); ?>" name="start_ip" id="start_ip"/> <?php echo __('Start IP of the range','smart-maintenance-mode'); ?> <br />
```

### 🔵 XSS — `smart-maintenance-mode.php:874` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -874 +874 @@
+			  // FIX: esc_html( $_POST['end_ip'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="text" size="25" value="<?php echo((isset($_POST['end_ip']) ? trim($_POST['end_ip']) : '')); ?>" name="end_ip" id="end_ip"/> <?php echo __('End IP of the range','smart-maintenance-mode'); ?> <br />
```

### 🔵 XSS — `smart-maintenance-mode.php:880` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -880 +880 @@
+			  // FIX: esc_html( $_POST['add_iprange'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="checkbox" <?php if(!isset($_POST['add_iprange']) || smm_is_checked('status')) echo 'checked="checked"'; ?> name="status" /> <?php echo __('Select the checkbox to set this range as active','smart-maintenance-mode'); ?> <br />
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `smart-maintenance-mode.php:487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -487 +487 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						if(!@move_uploaded_file($_FILES["smm_file"]["tmp_name"],	dirname(__FILE__)."/images/".$_FILES["smm_file"]["name"])){
```

### ⚫ XSS — `smart-maintenance-mode.php:714` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -714 +714 @@
+			  // FIX: esc_html( $_POST['smm_heading'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="text" size="25" value="<?php echo(htmlentities(isset($_POST['smm_heading']) ? stripslashes($_POST['smm_heading']) : (!empty($smm_heading) ? $smm_heading : ''))); ?>" name="smm_heading" id="smm_heading" /> <?php echo __('Enter the Heading for Maintenance Mode page','smart-maintenance-mode'); ?> <br /><br />
```

### ⚫ XSS — `smart-maintenance-mode.php:725` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -725 +725 @@
+			  // FIX: esc_html( $_POST['smm_subheading'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="text" size="25" value="<?php echo(htmlentities(isset($_POST['smm_subheading']) ? stripslashes($_POST['smm_subheading']) : (!empty($smm_subheading) ? $smm_subheading : ''))); ?>" name="smm_subheading" id="smm_subheading"/> <?php echo __('Enter the Sub Heading for Maintenance Mode page','smart-maintenance-mode'); ?> <br /><br />
```

### ⚫ XSS — `smart-maintenance-mode.php:816` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/smart-maintenance-mode.php
+++ b/smart-maintenance-mode.php
@@ -816 +816 @@
+            	// FIX: esc_html( $_POST['smm_html'] )   /* or esc_attr / wp_kses_post depending on context */
             	<textarea rows="4" cols="50" name="smm_html" id="smm_html"><?php echo(htmlentities(isset($_POST['smm_html']) ? stripslashes($_POST['smm_html']) : (!empty($smm_html) ? $smm_html : ''))); ?></textarea>
```

---

```
======================================
Round Summary

Target:          smart-maintenance-mode
Version:         1.5.3
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      11  FalsePositives(x-verified): 4
Root Cause:      <input type="radio" <?php if(empty($disable_smm) || @$_POST['disable_smm'] == 0)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
