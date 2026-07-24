# Vulnerability Scan Report — `social-networks-auto-poster-facebook-twitter-g` v4.4.7

- Generated: 2026-07-24 06:46:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d9a166e5c7cc3794579588e52294f839a33b2423020e09c9f6705ebc880c17b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 28 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 7 |
| ⚪ needs_review | 26 |
| ⚫ likely_false_positive | 66 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc-cl/fb.php:502` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/fb.php
+++ b/inc-cl/fb.php
@@ -502 +502 @@
+  // FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
   function importComments($options='', $postID='', $po='', $fbID='') { $ci = 0; if (empty($postID)) $postID = $_POST['pid']; //echo "Getting comments....";// $fbID = '1019404527_10212971242848671';
```

### 🟠 DESERIALIZE — `inc-cl/fb.php:504` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc-cl/fb.php
+++ b/inc-cl/fb.php
@@ -504 +504 @@
+    // FIX: json_decode($po) OR unserialize($po, ['allowed_classes' => false])
     if (empty($po)) { $po =  maybe_unserialize(get_post_meta($postID, 'snap'.strtoupper($_POST['nt']), true)); $po = $po[sanitize_key($_POST['ii'])]; }
```

### 🟠 XSS — `inc-cl/fl.php:47` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/fl.php
+++ b/inc-cl/fl.php
@@ -47 +47 @@
+           // FIX: esc_html( $access_token )   /* or esc_attr / wp_kses_post depending on context */
            echo "OK. Let's Get Profile: "; prr($access_token);
```

### 🟠 XSS — `inc-cl/ig.api.php:36` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/ig.api.php
+++ b/inc-cl/ig.api.php
@@ -36 +36 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             if (!empty($_POST)&&!empty($_POST['nxsact'])){  echo '<br/><b>Security Checkpoint</b><br/>';
```

### 🟠 XSS — `inc-cl/li.php:46` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/li.php
+++ b/inc-cl/li.php
@@ -46 +46 @@
-        if (stripos($_GET['error_description'],'rw_organization_admin')!==false) echo '<br/>It looks like Marketing API is not approved for your LinkedIn API V2 Application. Please use "Authorize without Marketing API".<br/>';        
+        // FIX: esc_html( $_GET['error_description'] )   /* or esc_attr / wp_kses_post depending on context */
+        if (stripos($_GET['error_description'],'rw_organization_admin')!==false) echo '<br/>It looks like Marketing API is not approved for your LinkedIn API V2 Application. Please use "Authorize without Marketing API".<br/>';
```

### 🟠 XSS — `inc-cl/li.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/li.php
+++ b/inc-cl/li.php
@@ -113 +113 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.'<option '.($options['pgID']=='p'?'selected="selected" ':'').'value="p">'.__('Profile').'</option>'.$pgs.'<option style="color:#BD5200" value="a">'.__('...enter the Page ID').'</option>';
```

### 🟠 XSS — `inc-cl/li.php:124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/li.php
+++ b/inc-cl/li.php
@@ -124 +124 @@
+         // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
          else { $outMsg = '<b style="color:red;">'.__('Login Problem').'&nbsp;-&nbsp;'.strip_tags($loginError).'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/li.php:126` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/li.php
+++ b/inc-cl/li.php
@@ -126 +126 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.$pgs.'<option style="color:#BD5200" value="a">'.__('...enter the Company Page ID').'</option>';
```

### 🟠 XSS — `inc-cl/li.php:137` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/li.php
+++ b/inc-cl/li.php
@@ -137 +137 @@
+         // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
          else { $outMsg = '<b style="color:red;">'.__('Login Problem').'&nbsp;-&nbsp;'.strip_tags($loginError).'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/li.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/li.php
+++ b/inc-cl/li.php
@@ -139 +139 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.$pgs.'<option style="color:#BD5200" value="a">'.__('...enter the Group ID').'</option>';
```

### 🟠 XSS — `inc-cl/pn.php:158` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/pn.php
+++ b/inc-cl/pn.php
@@ -158 +158 @@
+     // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
      if (!class_exists("nxsAPI_PN")) { $outMsg = '<b style="color:red;">'.__('API Not Found').'&nbsp;-&nbsp;'.$loginError.'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }  $nt = new nxsAPI_PN(); // prr($opVal);
```

### 🟠 XSS — `inc-cl/pn.php:165` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/pn.php
+++ b/inc-cl/pn.php
@@ -165 +165 @@
+         // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
          else { $outMsg = '<b style="color:red;">'.__('Login Problem').'&nbsp;-&nbsp;'.$loginError.'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/pn.php:167` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/pn.php
+++ b/inc-cl/pn.php
@@ -167 +167 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo (stripos($pgs, 'No Boards Found')===false?$pgCust:'').$pgs; // .'<option style="color:#BD5200" value="a">'.__('...enter the SubReddit ID').'</option>';
```

### 🟠 XSS — `inc-cl/rd.php:137` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/rd.php
+++ b/inc-cl/rd.php
@@ -137 +137 @@
+         // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
          else { $outMsg = '<b style="color:red;">'.__('Login Problem').'&nbsp;-&nbsp;'.$loginError.'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/rd.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/rd.php
+++ b/inc-cl/rd.php
@@ -139 +139 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.$pgs; // .'<option style="color:#BD5200" value="a">'.__('...enter the SubReddit ID').'</option>';
```

### 🟠 XSS — `inc-cl/tr.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/tr.php
+++ b/inc-cl/tr.php
@@ -62 +62 @@
+       // FIX: esc_html( $userinfo )   /* or esc_attr / wp_kses_post depending on context */
        if ($userinfo->meta->status=='401') { $outMsg = '<b style="color:red;">'.__('Auth Problem').' HTTP-401 (Not Authorized) &nbsp;-&nbsp;</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/tr.php:68` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/tr.php
+++ b/inc-cl/tr.php
@@ -68 +68 @@
+       // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
        } else { $outMsg = '<b style="color:red;">'.__('Auth Problem').' #2&nbsp;-&nbsp;'.$loginError.'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/tr.php:70` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/tr.php
+++ b/inc-cl/tr.php
@@ -70 +70 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.$pgs.'<option style="color:#BD5200" value="a">'.__('...enter the Blog ID').'</option>'; // .'<option style="color:#BD5200" value="a">'.__('...enter the SubReddit ID').'</option>';
```

### 🟠 XSS — `inc-cl/tw.php:312` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/inc-cl/tw.php
+++ b/inc-cl/tw.php
@@ -312 +312 @@
+        // FIX: esc_html( $_POST['pid'] )   /* or esc_attr / wp_kses_post depending on context */
         if ( !empty($_POST['pid']) ) printf( _n('%d comment has been imported.', '%d comments has been imported.', $ci, 'social-networks-auto-poster-facebook-twitter-g'), $ci );
```

### 🟠 XSS — `inc-cl/wl.php:524` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/inc-cl/wl.php
+++ b/inc-cl/wl.php
@@ -524 +524 @@
-    $email = $options['wlUName']; $boardID = $options['wlBoard'];  $pass = substr($options['wlPass'], 0, 5)=='g9c1a'?nsx_doDecode(substr($options['wlPass'], 5)):$options['wlPass'];// prr($boardID); prr($_POST); die();    
+    // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
+    $email = $options['wlUName']; $boardID = $options['wlBoard'];  $pass = substr($options['wlPass'], 0, 5)=='g9c1a'?nsx_doDecode(substr($options['wlPass'], 5)):$options['wlPass'];// prr($boardID); prr($_POST); die();
```

### 🟠 XSS — `inc-cl/xi.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/xi.php
+++ b/inc-cl/xi.php
@@ -53 +53 @@
+         // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
          else { $outMsg = '<b style="color:red;">'.__('Login Problem').'&nbsp;-&nbsp;'.$loginError.'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/xi.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/xi.php
+++ b/inc-cl/xi.php
@@ -55 +55 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.$pgs.'<option style="color:#BD5200" value="a">'.__('...enter the Company Page ID').'</option>';
```

### 🟠 XSS — `inc-cl/xi.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/xi.php
+++ b/inc-cl/xi.php
@@ -63 +63 @@
+         // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
          else { $outMsg = '<b style="color:red;">'.__('Login Problem').'&nbsp;-&nbsp;'.$loginError.'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/xi.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/xi.php
+++ b/inc-cl/xi.php
@@ -65 +65 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.$pgs.'<option style="color:#BD5200" value="a">'.__('...enter the Group ID').'</option>';
```

### 🟠 XSS — `inc-cl/xi.php:73` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/xi.php
+++ b/inc-cl/xi.php
@@ -73 +73 @@
+         // FIX: esc_html( $outMsg )   /* or esc_attr / wp_kses_post depending on context */
          else { $outMsg = '<b style="color:red;">'.__('Login Problem').'&nbsp;-&nbsp;'.$loginError.'</b>'; if (!empty($_POST['isOut'])) echo $outMsg; return $outMsg; }
```

### 🟠 XSS — `inc-cl/xi.php:75` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/xi.php
+++ b/inc-cl/xi.php
@@ -75 +75 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.$pgs.'<option style="color:#BD5200" value="a">'.__('...enter the Group Forum ID').'</option>';
```

### 🟠 XSS — `inc/nxs_class_snap.php:118` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_snap.php
+++ b/inc/nxs_class_snap.php
@@ -118 +118 @@
-      if (isset($_GET['redo']) && $_GET['redo']=='1'){ delete_option("NXS_cronCheck");  ?><script type="text/javascript">window.location = "<?php echo nxs_get_admin_url('admin.php?page=nxs-help&do=crtest'); ?>"</script><?php die(); }    
+      // FIX: esc_html( $_GET['redo'] )   /* or esc_attr / wp_kses_post depending on context */
+      if (isset($_GET['redo']) && $_GET['redo']=='1'){ delete_option("NXS_cronCheck");  ?><script type="text/javascript">window.location = "<?php echo nxs_get_admin_url('admin.php?page=nxs-help&do=crtest'); ?>"</script><?php die(); }
```

### 🟠 XSS — `inc/nxs_functions_wp.php:806` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -806 +806 @@
-if (!function_exists('nxs_doNewBPPost')){ function nxs_doNewBPPost($aid, $user_id, $content){ //prr($user_id); prr($content); die();    
+// FIX: esc_html( $aid )   /* or esc_attr / wp_kses_post depending on context */
+if (!function_exists('nxs_doNewBPPost')){ function nxs_doNewBPPost($aid, $user_id, $content){ //prr($user_id); prr($content); die();
```

### 🟢 XSS — `inc-cl/fl.php:58` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc-cl/fl.php
+++ b/inc-cl/fl.php
@@ -58 +58 @@
+// FIX: esc_html( $uinfo )   /* or esc_attr / wp_kses_post depending on context */
 } else die("<span style='color:red;'>ERROR: Authorization Error: <span style='color:darkred; font-weight: bold;'>".print_r($uinfo, true)."</span></span>");
```

### 🟢 XSS — `inc-cl/pk.php:32` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/inc-cl/pk.php
+++ b/inc-cl/pk.php
@@ -32 +32 @@
+// FIX: esc_html( $options['oAuthToken'] )   /* or esc_attr / wp_kses_post depending on context */
 $options['oAuthToken'] = $request_token['oauth_token']; $options['oAuthTokenSecret'] = $request_token['oauth_token_secret']; //prr($tum_oauth); prr($options); //die();
```

### 🟢 XSS — `inc-cl/pk.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/inc-cl/pk.php
+++ b/inc-cl/pk.php
@@ -55 +55 @@
+// FIX: esc_html( $options['pgID'] )   /* or esc_attr / wp_kses_post depending on context */
 else die("<span style='color:red;'>ERROR: Authorization Error: <span style='color:darkred; font-weight: bold;'>".$options['pgID']."</span></span>");
```

### 🟢 XSS — `inc-cl/sc.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/sc.php
+++ b/inc-cl/sc.php
@@ -53 +53 @@
+// FIX: esc_html( $options['appAppUserID'] )   /* or esc_attr / wp_kses_post depending on context */
 if (!empty($options['appAppUserID'])) {  echo '<br/><br/>All good?! Redirecting ..... <script type="text/javascript">window.location = "'.$nxs_snapSetPgURL.'"</script>'; die();}
```

### 🟢 XSS — `inc-cl/wl.php:528` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc-cl/wl.php
+++ b/inc-cl/wl.php
@@ -528 +528 @@
+// FIX: esc_html( $loginError )   /* or esc_attr / wp_kses_post depending on context */
 if ($loginError!==false) $loginError = doConnectToWaNeLo2($email, $pass);  if ($loginError!==false) {echo $loginError; nxs_addToLogN('E', 'Error', $logNT, '-=ERROR=- '.print_r($loginError, true), $extInfo); return "BAD USER/PASS";}
```

### 🟢 RCE — `inc/nxs_class_flt.php:268` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `create_function`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches create_function

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_flt.php
+++ b/inc/nxs_class_flt.php
@@ -268 +268 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $pval['rpstCustTD'] ) + allowlist
 $pval['rpstCustTD'] = array_filter($pval['rpstCustTD'], create_function('$value', 'global $nxs_cTime; return !empty($value) && strtotime($value)>$nxs_cTime;'));  sort($pval['rpstCustTD']);  $optionsii['rpstCustTD'] = $pval['rpstCustTD'];
```

### 🟢 XSS — `inc/nxs_class_flt.php:872` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data/$post_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_flt.php
+++ b/inc/nxs_class_flt.php
@@ -872 +872 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 { //echo "<br/> = ".$post_id." ~ ".$key; prr($data);
```

### 🟢 XSS — `inc/nxs_functions.php:3` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $str)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions.php
+++ b/inc/nxs_functions.php
@@ -3 +3 @@
+// FIX: esc_html( $f )   /* or esc_attr / wp_kses_post depending on context */
 { $f = ''; $t = debug_backtrace(); if (isset($t[2])) $f = $t[2]['function']; echo $f.(!empty($id)?' ('.$id.')':'')."<br/><pre>"; print_r($str); echo "</pre>\r\n"; }
```

### 🟢 DESERIALIZE — `inc/nxs_functions_wp.php:579` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -579 +579 @@
+// FIX: json_decode($options['errNotifEmailCB']) OR unserialize($options['errNotifEmailCB'], ['allowed_classes' => false])
 if (isset($options['errNotifEmailCB']) && (int)$options['errNotifEmailCB'] == 1 && isset($options['errNotifEmail']) && trim($options['errNotifEmail']) != '') { $logToSend = maybe_unserialize(get_option('NSX_LogToEmail')); //  prr($logToSend);
```

### 🟢 XSS — `inc/nxs_functions_wp.php:827` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -827 +827 @@
+// FIX: esc_html( $logNT )   /* or esc_attr / wp_kses_post depending on context */
 nxs_addToLogN('E', 'Error', $logNT, '-=ERROR=- '.print_r($ret, true), ''); $postResults .= $logNT ." - Error (Please see log)<br/>";   $postResultsArr['errors']++;
```

### 🔵 XSS — `inc-cl/fb.php:141` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc-cl/fb.php
+++ b/inc-cl/fb.php
@@ -141 +141 @@
+     // FIX: esc_html( $_POST['isOut'] )   /* or esc_attr / wp_kses_post depending on context */
      if (!empty($_POST['isOut'])) echo $pgCust.$pgs.'<option style="color:#BD5200" value="a">'.__('...enter the Page or Group ID').'</option>'; // .'<option style="color:#BD5200" value="a">'.__('...enter the SubReddit ID').'</option>';
```

### 🔵 DESERIALIZE — `inc/nxs_class_ntlist.php:443` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches maybe_unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -443 +443 @@
-      foreach ($options[$nt] as $ii=>$nto) if ($ii==$_POST['nid']) {  $nto['ii'] = $ii; $nto['pType'] = 'aj';  $po =  get_post_meta($postID, 'snap'.$ntU, true); $po =  maybe_unserialize($po); $clName = 'nxs_snapClass'.$ntU; $ntClInst = new $clName(); 
+      // FIX: json_decode($options[$nt]) OR unserialize($options[$nt], ['allowed_classes' => false])
+      foreach ($options[$nt] as $ii=>$nto) if ($ii==$_POST['nid']) {  $nto['ii'] = $ii; $nto['pType'] = 'aj';  $po =  get_post_meta($postID, 'snap'.$ntU, true); $po =  maybe_unserialize($po); $clName = 'nxs_snapClass'.$ntU; $ntClInst = new $clName();
```

### 🔵 LFI — `inc/nxs_class_snap.php:175` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_snap.php
+++ b/inc/nxs_class_snap.php
@@ -175 +175 @@
+      // FIX: use an allowlist; validate_file($secCheck) and restrict to a known base dir
       if ($secCheck!==false && isset($_FILES['impFileSettings_button']) && is_uploaded_file($_FILES['impFileSettings_button']['tmp_name'])) { $fileData = trim(file_get_contents($_FILES['impFileSettings_button']['tmp_name']));
```

### 🔵 DESERIALIZE — `inc/nxs_class_snap.php:177` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_snap.php
+++ b/inc/nxs_class_snap.php
@@ -177 +177 @@
+        // FIX: json_decode($uplOpt) OR unserialize($uplOpt, ['allowed_classes' => false])
         $uplOpt = maybe_unserialize($fileData); if (is_array($uplOpt) && (isset($uplOpt['imgNoCheck']) || isset($uplOpt['useSSLCert'])) ) { $options = $uplOpt; //### V3 import
```

### 🔵 XSS — `inc/nxs_functions_adv.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -39 +39 @@
+    // FIX: esc_html( $my_post )   /* or esc_attr / wp_kses_post depending on context */
     $my_post = array( 'post_title' => $ttl, 'post_content' => $_POST['mText'], 'post_status' => 'publish', 'post_author' => $user_id, 'post_type' => 'nxs_qp', 'post_category' => array(  ) );//               prr($_POST); die();
```

### 🔵 XSS — `inc/nxs_functions_adv.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -60 +60 @@
+  // FIX: esc_html( $_POST['nxsact'] )   /* or esc_attr / wp_kses_post depending on context */
   if ($_POST['nxsact']=='getItFromNT') { $ntU = strtoupper($_POST['nt']); $clName = 'nxs_snapClass'.$ntU; $ntObj = new $clName(); $fName = $_POST['fName']; $ntObj->$fName($networks); die();}
```

### 🔵 XSS — `inc/nxs_functions_wp.php:629` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -629 +629 @@
+// FIX: esc_html( $prm )   /* or esc_attr / wp_kses_post depending on context */
 if (!function_exists("nxs_rfLgo_ajax")) { function nxs_rfLgo_ajax() { check_ajax_referer('nxsSsPageWPN');  echo "Y:"; $prm = $_POST['prm'];
```

### ⚪ LFI — `inc-cl/apis/OAuth.php:270` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc-cl/apis/OAuth.php
+++ b/inc-cl/apis/OAuth.php
@@ -270 +270 @@
+          // FIX: use an allowlist; validate_file($POST_INPUT) and restrict to a known base dir
           file_get_contents(self::$POST_INPUT)
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:72` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -72 +72 @@
-    function showNoAPIMsg($ii, $options){ ?> <div id="do<?php echo $this->ntInfo['code'].$ii; ?>Div" class="insOneDiv<?php echo " clNewNTSets"; ?>"><div style="border: 2px solid darkred; padding: 25px 15px 15px 15px; margin: 3px; background-color: #fffaf0;"> 
+    // FIX: esc_html( $ii )   /* or esc_attr / wp_kses_post depending on context */
+    function showNoAPIMsg($ii, $options){ ?> <div id="do<?php echo $this->ntInfo['code'].$ii; ?>Div" class="insOneDiv<?php echo " clNewNTSets"; ?>"><div style="border: 2px solid darkred; padding: 25px 15px 15px 15px; margin: 3px; background-color: #fffaf0;">
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:83` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -83 +83 @@
+    // FIX: esc_html( $ii )   /* or esc_attr / wp_kses_post depending on context */
     public function showGNewNTSettings($ii,$options) { ?><div id="dom<?php echo $this->ntInfo['code'].$ii; ?>Div"> <?php if(!$this->checkIfFunc()) $this->showNoAPIMsg($ii,$options); else $this->showNTSettings($ii, $options, true);  ?></div> <?php }
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:89` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -89 +89 @@
+      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
       <div id="do<?php echo $this->ntInfo['code'].$ii; ?>Div" class="insOneDiv<?php if ($isNew) echo " clNewNTSets"; ?>">   <input type="hidden" name="apDoS<?php echo $this->ntInfo['code'].$ii; ?>" value="0" id="apDoS<?php echo $this->ntInfo['code'].$ii; ?>" />
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:99` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -99 +99 @@
-          <li><a href="#nsx<?php echo $nt.$ii ?>_tab1"><?php _e('Account Info', 'social-networks-auto-poster-facebook-twitter-g'); ?></a></li>    
+          // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
+          <li><a href="#nsx<?php echo $nt.$ii ?>_tab1"><?php _e('Account Info', 'social-networks-auto-poster-facebook-twitter-g'); ?></a></li>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:100` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -100 +100 @@
-          <?php if (!$isNew) { ?>  <li><a id="nsx<?php echo $nt.$ii ?>_tabAdv" href="#nsx<?php echo $nt.$ii ?>_tab2"><?php _e('Advanced', 'social-networks-auto-poster-facebook-twitter-g'); ?></a></li>  <?php } ?>        
+          // FIX: esc_html( $isNew )   /* or esc_attr / wp_kses_post depending on context */
+          <?php if (!$isNew) { ?>  <li><a id="nsx<?php echo $nt.$ii ?>_tabAdv" href="#nsx<?php echo $nt.$ii ?>_tab2"><?php _e('Advanced', 'social-networks-auto-poster-facebook-twitter-g'); ?></a></li>  <?php } ?>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:103` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -103 +103 @@
+          // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
           <div id="nsx<?php echo $nt.$ii ?>_tab1" class="nsx_tab_content" style="background-image: url(<?php echo NXS_PLURL; ?>img/<?php echo (!empty($this->ntInfo['imgcode']))?$this->ntInfo['imgcode']:$nt; ?>-bg.png); background-repeat: no-repeat;  background-position:90% 10%;">
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -118 +118 @@
-            <div id="nsx<?php echo $nt.$ii ?>_tab2" class="nsx_tab_content"> 
+            // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
+            <div id="nsx<?php echo $nt.$ii ?>_tab2" class="nsx_tab_content">
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:177` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -177 +177 @@
-      <div class="nxs_tls_bd"><?php $nxsHTDP = nxs_getFromGlobalOpt('nxsHTDP'); if ($nxsHTDP=='I') _e('Not Compatible with "Publish Immediately"'); else echo nxs_v4doSMAS4($nt, $ii, $opts); ?></div>      
+      // FIX: esc_html( $nxsHTDP )   /* or esc_attr / wp_kses_post depending on context */
+      <div class="nxs_tls_bd"><?php $nxsHTDP = nxs_getFromGlobalOpt('nxsHTDP'); if ($nxsHTDP=='I') _e('Not Compatible with "Publish Immediately"'); else echo nxs_v4doSMAS4($nt, $ii, $opts); ?></div>
```

### ⚪ DESERIALIZE — `inc/nxs_class_ntlist.php:327` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -327 +327 @@
+      // FIX: json_decode($pMeta) OR unserialize($pMeta, ['allowed_classes' => false])
       $pMeta = maybe_unserialize(get_post_meta( $post->ID, 'snap'.$this->ntInfo['code'], true)); if (is_array($pMeta) && !empty($pMeta[$ii])) $pbo = $this->adjMetaOpt($pbo, $pMeta[$ii]); $pbo['ii'] = $ii;  ?>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:328` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -328 +328 @@
+      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
       <div id="dom<?php echo $this->ntInfo['code'].$ii; ?>Div" style=" padding-bottom: 3px;<?php echo ($pbo['hideMe'] || ($cbo>7 && $jj>5))?'display:none;':'';?>" class="nxs_ntGroupWrapper<?php echo ($cbo>7 && $jj>5)?' showMore'.$this->ntInfo['code']:''; ?>"  onmouseover="if(!jQuery('#nxsNTSetDiv<?php echo $this->ntInfo['code'].$ii; ?>').is(':visible')) jQuery('.showInlineMenu<?php echo $this->ntInfo['code'].$ii; ?>').show();jQuery(this).addClass('nxsHiLightBorder');" onmouseout="jQuery('.showInlineMenu<?php echo $this->ntInfo['code'].$ii; ?>').hide();jQuery(this).removeClass('nxsHiLightBorder');">
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:329` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -329 +329 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <div <?php if (!$this->isMobile) {?>class="nxsEdWrapper"<?php } ?> style=" margin:0px;padding-left:0px; position: relative;"> <img id="<?php echo $this->ntInfo['code'].$ii;?>LoadingImg" style="display: none;" src='<?php echo NXS_PLURL; ?>img/ajax-loader-sm.gif' />
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:346` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -346 +346 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             <strong class="nsx_iconedTitle" style="margin-bottom:1px;background-image:url(<?php echo NXS_PLURL;?>img/<?php echo (!empty($this->ntInfo['imgcode']))?$this->ntInfo['imgcode']:$this->ntInfo['lcode']; ?>16.png);font-size: 13px;"><b style="color: #005800;"><?php echo (!empty($pbo['nName']))?$pbo['nName']:($this->ntInfo['name']." #".$ii); ?></b></strong>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:351` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -351 +351 @@
+              // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
               <span style="padding-left: 0px; display: none;" class="showInlineMenu<?php echo $this->ntInfo['code'].$ii; ?>"> <?php echo $this->isMobile?'<br/>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;':''; ?>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:366` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -366 +366 @@
+                  // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                   if (!$this->isMobile) {printf( __( 'Posted on', 'nxs_snap' ), $ntName); ?>  <?php echo (isset($pMeta[$ii]['pDate']) && $pMeta[$ii]['pDate']!='')?(nxs_adjTime($pMeta[$ii]['pDate'])):"";} else {  _e('[Post Link]', 'social-networks-auto-poster-facebook-twitter-g'); }?></a>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:366` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -366 +366 @@
+                  // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                   if (!$this->isMobile) {printf( __( 'Posted on', 'nxs_snap' ), $ntName); ?>  <?php echo (isset($pMeta[$ii]['pDate']) && $pMeta[$ii]['pDate']!='')?(nxs_adjTime($pMeta[$ii]['pDate'])):"";} else {  _e('[Post Link]', 'social-networks-auto-poster-facebook-twitter-g'); }?></a>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:371` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -371 +371 @@
+                     // FIX: esc_html( $ntU )   /* or esc_attr / wp_kses_post depending on context */
                      <span style="font-size: 10px;"><a id="pstd<?php echo $ntU.$ii.'-'.$jj; ?>" href="<?php echo $lnk['l']; ?>" target="_blank"><?php printf( __( 'Posted on', 'nxs_snap' ), $ntName); ?>  <?php echo (isset($lnk['d']) && $lnk['d']!='')?(nxs_adjTime($lnk['d'])):""; ?></a> - [<?php if ($lnk['w']=='a') _e('Manually', 'social-networks-auto-poster-facebook-twitter-g'); elseif ($lnk['w']=='s') _e('Autoposted', 'social-networks-auto-poster-facebook-twitter-g'); elseif ($lnk['w']=='r') _e('Reposter', 'social-networks-auto-poster-facebook-twitter-g'); ?>]</span><br/>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:371` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -371 +371 @@
+                     // FIX: esc_html( $ntU )   /* or esc_attr / wp_kses_post depending on context */
                      <span style="font-size: 10px;"><a id="pstd<?php echo $ntU.$ii.'-'.$jj; ?>" href="<?php echo $lnk['l']; ?>" target="_blank"><?php printf( __( 'Posted on', 'nxs_snap' ), $ntName); ?>  <?php echo (isset($lnk['d']) && $lnk['d']!='')?(nxs_adjTime($lnk['d'])):""; ?></a> - [<?php if ($lnk['w']=='a') _e('Manually', 'social-networks-auto-poster-facebook-twitter-g'); elseif ($lnk['w']=='s') _e('Autoposted', 'social-networks-auto-poster-facebook-twitter-g'); elseif ($lnk['w']=='r') _e('Reposter', 'social-networks-auto-poster-facebook-twitter-g'); ?>]</span><br/>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:396` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -396 +396 @@
+             // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
              if (!$this->isMobile) {printf( __( 'Posted on', 'nxs_snap' ), $ntName); ?>  <?php echo (isset($pMeta[$ii]['pDate']) && $pMeta[$ii]['pDate']!='')?(nxs_adjTime($pMeta[$ii]['pDate'])):"";} else {  _e('[Post Link]', 'social-networks-auto-poster-facebook-twitter-g'); }?></a></span>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:396` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -396 +396 @@
+             // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
              if (!$this->isMobile) {printf( __( 'Posted on', 'nxs_snap' ), $ntName); ?>  <?php echo (isset($pMeta[$ii]['pDate']) && $pMeta[$ii]['pDate']!='')?(nxs_adjTime($pMeta[$ii]['pDate'])):"";} else {  _e('[Post Link]', 'social-networks-auto-poster-facebook-twitter-g'); }?></a></span>
```

### ⚪ XSS — `inc/nxs_class_ntlist.php:406` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -406 +406 @@
-        <div id="nxsNTSetDiv<?php echo $this->ntInfo['code'].$ii; ?>" class="nxsEdPostMetaBlockBody" style="border: 1px solid #E0E0E0;display:<?php echo $pbo['do']>'0'?'block':'none'; ?>;">        
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+        <div id="nxsNTSetDiv<?php echo $this->ntInfo['code'].$ii; ?>" class="nxsEdPostMetaBlockBody" style="border: 1px solid #E0E0E0;display:<?php echo $pbo['do']>'0'?'block':'none'; ?>;">
```

### ⚪ DESERIALIZE — `inc/nxs_class_ntlist.php:421` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -421 +421 @@
-    public function nxs_tmpltImportComments($post, $ntOpt, $ii){ $pMeta = maybe_unserialize(get_post_meta( $post->ID, 'snap'.$this->ntInfo['code'], true)); 
+    // FIX: json_decode($post) OR unserialize($post, ['allowed_classes' => false])
+    public function nxs_tmpltImportComments($post, $ntOpt, $ii){ $pMeta = maybe_unserialize(get_post_meta( $post->ID, 'snap'.$this->ntInfo['code'], true));
```

### ⚪ DESERIALIZE — `inc/nxs_class_ntlist.php:454` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -454 +454 @@
-    function metaMarkAsPosted($postID, $ii, $args=''){ $nt = $this->ntInfo['code']; $mpo =  get_post_meta($postID, 'snap'.$nt, true); $mpo =  maybe_unserialize($mpo); 
+    // FIX: json_decode($postID) OR unserialize($postID, ['allowed_classes' => false])
+    function metaMarkAsPosted($postID, $ii, $args=''){ $nt = $this->ntInfo['code']; $mpo =  get_post_meta($postID, 'snap'.$nt, true); $mpo =  maybe_unserialize($mpo);
```

### ⚪ DESERIALIZE — `inc/nxs_class_ntlist.php:461` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -461 +461 @@
+        // FIX: json_decode($pHistory) OR unserialize($pHistory, ['allowed_classes' => false])
         $pHistory =  maybe_unserialize(get_post_meta($postID, '_snapPHST', true)); if (empty($pHistory)) $pHistory = array(); $pHistory[strtolower($nt)][$ii][] = array('l'=> $args['postURL'], 'id'=>$args['pgID'], 'd'=>$args['pDate'], 'w'=>$w);
```

### ⚪ XSS — `inc/nxs_class_snap.php:118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_snap.php
+++ b/inc/nxs_class_snap.php
@@ -118 +118 @@
-      if (isset($_GET['redo']) && $_GET['redo']=='1'){ delete_option("NXS_cronCheck");  ?><script type="text/javascript">window.location = "<?php echo nxs_get_admin_url('admin.php?page=nxs-help&do=crtest'); ?>"</script><?php die(); }    
+      // FIX: esc_html( $_GET['redo'] )   /* or esc_attr / wp_kses_post depending on context */
+      if (isset($_GET['redo']) && $_GET['redo']=='1'){ delete_option("NXS_cronCheck");  ?><script type="text/javascript">window.location = "<?php echo nxs_get_admin_url('admin.php?page=nxs-help&do=crtest'); ?>"</script><?php die(); }
```

### ⚪ XSS — `inc/nxs_functions_wp.php:764` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -764 +764 @@
+    // FIX: esc_html( $pst )   /* or esc_attr / wp_kses_post depending on context */
     } else echo nxs_postFromForm($pst, $networks);
```

## Cross-verified false positives

### ⚫ LFI — `inc-cl/fl.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/fl.php
+++ b/inc-cl/fl.php
@@ -27 +27 @@
+      // FIX: use an allowlist; validate_file($_GET['auth']) and restrict to a known base dir
       if ( isset($_GET['auth']) && $_GET['auth']==$ntInfo['lcode']){ require_once('apis/scOAuth.php');
```

### ⚫ LFI — `inc-cl/fl.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/fl.php
+++ b/inc-cl/fl.php
@@ -39 +39 @@
+       // FIX: use an allowlist; validate_file($_GET['auth']) and restrict to a known base dir
        if ( isset($_GET['auth']) && $_GET['auth']==$ntInfo['lcode'].'a'){ require_once('apis/scOAuth.php');
```

### ⚫ LFI — `inc-cl/pk.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/pk.php
+++ b/inc-cl/pk.php
@@ -29 +29 @@
+        // FIX: use an allowlist; validate_file($_GET['auth']) and restrict to a known base dir
         if ( isset($_GET['auth']) && $_GET['auth']=='pk'){ require_once('apis/plurkOAuth.php'); prr($options, 'OPTS:');  prr($this->nt, 'OPTS:');
```

### ⚫ LFI — `inc-cl/pk.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/pk.php
+++ b/inc-cl/pk.php
@@ -39 +39 @@
+        // FIX: use an allowlist; validate_file($_GET['auth']) and restrict to a known base dir
         if ( isset($_GET['auth']) && $_GET['auth']=='pka'){ require_once('apis/plurkOAuth.php');
```

### ⚫ LFI — `inc-cl/sc.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/sc.php
+++ b/inc-cl/sc.php
@@ -27 +27 @@
+        // FIX: use an allowlist; validate_file($_GET['auth']) and restrict to a known base dir
         if ( isset($_GET['auth']) && $_GET['auth']==$ntInfo['lcode']){ require_once('apis/scOAuth.php');
```

### ⚫ LFI — `inc-cl/sc.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/sc.php
+++ b/inc-cl/sc.php
@@ -42 +42 @@
+        // FIX: use an allowlist; validate_file($_GET['auth']) and restrict to a known base dir
         if ( isset($_GET['auth']) && $_GET['auth']==$ntInfo['lcode'].'a'){ require_once('apis/scOAuth.php');
```

### ⚫ LFI — `inc-cl/tr.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/tr.php
+++ b/inc-cl/tr.php
@@ -31 +31 @@
+        // FIX: use an allowlist; validate_file($_GET['auth']) and restrict to a known base dir
         if ( isset($_GET['auth']) && $_GET['auth']=='tr'){ $this->showAuthTop(); require_once('apis/trOAuth.php');
```

### ⚫ LFI — `inc-cl/tr.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/tr.php
+++ b/inc-cl/tr.php
@@ -40 +40 @@
+        // FIX: use an allowlist; validate_file($_GET['auth']) and restrict to a known base dir
         if ( isset($_GET['auth']) && $_GET['auth']=='tra'){ $this->showAuthTop(); require_once('apis/trOAuth.php'); prr($options);
```

### ⚫ LFI — `inc-cl/tr.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc-cl/tr.php
+++ b/inc-cl/tr.php
@@ -60 +60 @@
-     if (empty($_POST['force']) && !empty($opVal['blogList']) ) $pgs = $opVal['blogList']; else { $options = $networks['tr'][$ii]; require_once('apis/trOAuth.php'); 
+     // FIX: use an allowlist; validate_file($_POST['force']) and restrict to a known base dir
+     if (empty($_POST['force']) && !empty($opVal['blogList']) ) $pgs = $opVal['blogList']; else { $options = $networks['tr'][$ii]; require_once('apis/trOAuth.php');
```

### ⚫ XSS — `inc/nxs_functions_engine.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_engine.php
+++ b/inc/nxs_functions_engine.php
@@ -314 +314 @@
+    // FIX: esc_html( $_GET['nxs-cronrun'] )   /* or esc_attr / wp_kses_post depending on context */
     if (isset($_GET['nxs-cronrun'])) { nxs_checkQuery(); /* nxs_recountQueryTimes(); */ die(); }
```

### ⚫ DESERIALIZE — `inc/nxs_functions_wp.php:600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $log); second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -600 +600 @@
+// FIX: json_decode($logDB) OR unserialize($logDB, ['allowed_classes' => false])
 $logDB = maybe_unserialize(get_option('NSX_LogToEmail')); if (!is_array($logDB)) $logDB = array(); $logDB[] = $logItem; delete_option("NSX_LogToEmail"); add_option("NSX_LogToEmail", $logDB, '', 'no');
```

### ⚫ DESERIALIZE — `inc/nxs_class_flt.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_flt.php
+++ b/inc/nxs_class_flt.php
@@ -244 +244 @@
+        // FIX: json_decode($optionsii) OR unserialize($optionsii, ['allowed_classes' => false])
         $optionsii = maybe_unserialize(get_post_meta( $post_id, 'nxs_rpstr', true )); $pval = $_POST['nxs_rpstr']; if (empty($optionsii)) $optionsii = array();
```

### ⚫ XSS — `inc/nxs_functions_adv.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -10 +10 @@
+    // FIX: esc_html( $nxs_SNAP )   /* or esc_attr / wp_kses_post depending on context */
     $nxs_SNAP->setSettingsFromPOST(); $nxs_SNAP->saveNetworksOptions('',1); /* prr($_POST); prr($nxs_SNAP->nxs_accts);  */ die('OK');
```

### ⚫ XSS — `inc/nxs_functions_adv.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -16 +16 @@
+    // FIX: esc_html( $nxs_SNAP )   /* or esc_attr / wp_kses_post depending on context */
     } $nxs_SNAP->saveNetworksOptions($networks); /* prr($nxs_SNAP->nxs_options); /* prr($_POST); prr($nxs_SNAP->nxs_accts);  */ die('OK');
```

### ⚫ DESERIALIZE — `inc/nxs_functions_adv.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -103 +103 @@
+    // FIX: json_decode($savedMeta) OR unserialize($savedMeta, ['allowed_classes' => false])
     $savedMeta = maybe_unserialize(get_post_meta($id, 'snap'.$ntU, true)); if (empty($savedMeta)) $savedMeta = array();  $savedMeta[$ii][$fname] = $_POST['cval']; // prr($savedMeta);
```

### ⚫ DESERIALIZE — `inc/nxs_functions_adv.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -219 +219 @@
+  // FIX: json_decode($_POST['nxsact']) OR unserialize($_POST['nxsact'], ['allowed_classes' => false])
   if ($_POST['nxsact']=='resetSNAPCron') { $cron = maybe_unserialize(get_option('cron')); $cronX = $cron;
```

### ⚫ HEADER_INJECTION — `inc/nxs_functions_wp.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches header, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -670 +670 @@
- header("Cache-Control: "); header("Content-type: text/plain"); header('Content-Disposition: attachment; filename="'.$filename.'"'); 
+ // FIX: strip CR/LF and sanitize before header( $filename )
+ header("Cache-Control: "); header("Content-type: text/plain"); header('Content-Disposition: attachment; filename="'.$filename.'"');
```

### ⚫ XSS — `inc-cl/fb.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc-cl/fb.php
+++ b/inc-cl/fb.php
@@ -41 +41 @@
+      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
       $this->showAuthTop(); echo "--== Auth ==--"; $at = sanitize_text_field($_GET['code']);  $ii = sanitize_text_field(str_replace('nxs-fb-','',$_GET['state'])); $gGet = array();
```

### ⚫ XSS — `inc/nxs_class_mgmt.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_mgmt.php
+++ b/inc/nxs_class_mgmt.php
@@ -162 +162 @@
+               // FIX: esc_html( $_GET['item'] )   /* or esc_attr / wp_kses_post depending on context */
                wp_delete_post(intval($_GET['item'])); ?> <script type="text/javascript">window.location = "<?php echo esc_url(nxs_get_admin_url('admin.php?page=nxssnap-reposter')); ?>"</script>  <?php
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -90 +90 @@
+        // FIX: esc_html( $isNew )   /* or esc_attr / wp_kses_post depending on context */
         <?php if ($isNew) { ?>    <input type="hidden" name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][do]" value="1" id="apDoNew<?php echo $this->ntInfo['code'].$ii; ?>" /> <?php } ?>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -96 +96 @@
+          // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
           <input name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][nName]" id="<?php echo esc_attr($nt); ?>nName<?php echo esc_attr($ii); ?>" style="font-weight: bold; color: #005800; border: 1px solid #ACACAC;" class="nxAccEdElem" value="<?php _e(apply_filters('format_to_edit', htmlentities($options['nName'], ENT_COMPAT, "UTF-8")), 'social-networks-auto-poster-facebook-twitter-g') ?>" /> <span title="Favorite account" id="nFav-<?php echo esc_attr($nt.$ii); ?>" data-nt="<?php echo esc_attr($nt); ?>" data-ii="<?php echo esc_attr($ii); ?>" class="nxsnFav dashicons dashicons-star-filled <?php if (!empty($options['fav'])) echo "nxsOrange"; ?>" onclick="nxsnFavChange(jQuery(this))">&nbsp;</span>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -113 +113 @@
+            // FIX: esc_html( $isNew )   /* or esc_attr / wp_kses_post depending on context */
             <?php if ($isNew) { ?> <input type="hidden" name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][do]" value="1" /> <?php } ?>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -114 +114 @@
+            // FIX: esc_html( $isFin )   /* or esc_attr / wp_kses_post depending on context */
             <?php if ($isFin) { ?>  <b><?php _e('Test your settings', 'social-networks-auto-poster-facebook-twitter-g'); ?>:</b>&nbsp;&nbsp;&nbsp; <a href="#" class="NXSButton" onclick="testPost('<?php echo esc_attr($this->ntInfo['code']); ?>', '<?php echo esc_attr($ii); ?>'); return false;"><?php printf( __( 'Submit Test Post to %s', 'social-networks-auto-poster-facebook-twitter-g' ), $this->ntInfo['name']); ?></a><?php } ?>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -114 +114 @@
+            // FIX: esc_html( $isFin )   /* or esc_attr / wp_kses_post depending on context */
             <?php if ($isFin) { ?>  <b><?php _e('Test your settings', 'social-networks-auto-poster-facebook-twitter-g'); ?>:</b>&nbsp;&nbsp;&nbsp; <a href="#" class="NXSButton" onclick="testPost('<?php echo esc_attr($this->ntInfo['code']); ?>', '<?php echo esc_attr($ii); ?>'); return false;"><?php printf( __( 'Submit Test Post to %s', 'social-networks-auto-poster-facebook-twitter-g' ), $this->ntInfo['name']); ?></a><?php } ?>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -125 +125 @@
-          <input type="button" id="svBtn<?php echo $nt.$ii ?>" onclick="nxs_svSetAdv('<?php echo esc_attr($nt); ?>', '<?php echo esc_attr($ii); ?>', '<?php echo $isNew?'dom'.$ntU.$ii.'Div':'nxsAllAccntsDiv'; ?>','nxs<?php echo $ntU; ?>MsgDiv<?php echo esc_attr($ii); ?>','<?php echo $isNew?'r':''; ?>','1'); return false;" class="button-primary" value="<?php echo $isNew?__('Add Account', 'nxs_snap'):__('Update Account Info', 'nxs_snap'); ?>" />            
+          // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
+          <input type="button" id="svBtn<?php echo $nt.$ii ?>" onclick="nxs_svSetAdv('<?php echo esc_attr($nt); ?>', '<?php echo esc_attr($ii); ?>', '<?php echo $isNew?'dom'.$ntU.$ii.'Div':'nxsAllAccntsDiv'; ?>','nxs<?php echo $ntU; ?>MsgDiv<?php echo esc_attr($ii); ?>','<?php echo $isNew?'r':''; ?>','1'); return false;" class="button-primary" value="<?php echo $isNew?__('Add Account', 'nxs_snap'):__('Update Account Info', 'nxs_snap'); ?>" />
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -127 +127 @@
+          // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
           <div id="nxsSaveLoadingImg<?php echo esc_attr($nt.$ii); ?>" class="doneMsg">Saving.....</div> <div id="doneMsg<?php echo esc_attr($nt.$ii); ?>" class="doneMsg">Done</div>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -142 +142 @@
-      <h3 style="padding-left: 15px; font-size: 16px;"><input type="checkbox" class="nxs_acctcb" <?php if (!empty($options['useSURL'])) echo "checked"; ?>  name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][useSURL]" value="1" /> 
+      // FIX: esc_html( $options['useSURL'] )   /* or esc_attr / wp_kses_post depending on context */
+      <h3 style="padding-left: 15px; font-size: 16px;"><input type="checkbox" class="nxs_acctcb" <?php if (!empty($options['useSURL'])) echo "checked"; ?>  name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][useSURL]" value="1" />
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -153 +153 @@
-         <input value="1" name="<?php echo $nt ?>[<?php echo esc_attr($ii); ?>][pts][<?php echo $pt; ?>]" type="checkbox" class="nxs_acctcb" <?php if ($isFOn) echo "checked"; ?> /><?php echo $pt; ?><br/>          
+         // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
+         <input value="1" name="<?php echo $nt ?>[<?php echo esc_attr($ii); ?>][pts][<?php echo $pt; ?>]" type="checkbox" class="nxs_acctcb" <?php if ($isFOn) echo "checked"; ?> /><?php echo $pt; ?><br/>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -160 +160 @@
-      <input value="1" name="<?php echo $nt ?>[<?php echo esc_attr($ii); ?>][fltrsOn]" type="checkbox" onchange="if (jQuery(this).is(':checked')) jQuery('#nxs_flrts<?php echo esc_attr($nt.$ii); ?>').show(); else jQuery('#nxs_flrts<?php echo esc_attr($nt.$ii); ?>').hide();" class="nxs_acctcb" <?php if ($isFOn) echo "checked"; ?> /> 
+      // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
+      <input value="1" name="<?php echo $nt ?>[<?php echo esc_attr($ii); ?>][fltrsOn]" type="checkbox" onchange="if (jQuery(this).is(':checked')) jQuery('#nxs_flrts<?php echo esc_attr($nt.$ii); ?>').show(); else jQuery('#nxs_flrts<?php echo esc_attr($nt.$ii); ?>').hide();" class="nxs_acctcb" <?php if ($isFOn) echo "checked"; ?> />
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -161 +161 @@
-      <?php  _e('Filter Posts (Only posts that meet the following criteria will be autoposted)', 'social-networks-auto-poster-facebook-twitter-g'); ?> </h3><div id="nxs_flrts<?php echo esc_attr($nt.$ii); ?>" style="margin-left: 30px;<?php if (!$isFOn) echo "display:none;"; ?>"> 
+      // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
+      <?php  _e('Filter Posts (Only posts that meet the following criteria will be autoposted)', 'social-networks-auto-poster-facebook-twitter-g'); ?> </h3><div id="nxs_flrts<?php echo esc_attr($nt.$ii); ?>" style="margin-left: 30px;<?php if (!$isFOn) echo "display:none;"; ?>">
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -165 +165 @@
+     // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
      <div id="nxs_flrts<?php echo esc_attr($nt.$ii); ?>" style="margin-left: 16px;"> <?php  _e('What image size should be used if several sizes are avalible', 'social-networks-auto-poster-facebook-twitter-g'); ?> <br/>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -182 +182 @@
+      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
       <div style="width:100%;"><strong><?php echo $this->ntInfo['name']; ?>&nbsp;<?php _e('Login', 'social-networks-auto-poster-facebook-twitter-g'); if ($t=='e') { echo " "; _e('Email', 'social-networks-auto-poster-facebook-twitter-g'); } ?>:</strong> </div><input name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][uName]" id="ap<?php echo $ntU; ?>UName<?php echo esc_attr($ii); ?>" class="nxAccEdElem" value="<?php echo htmlentities($u, ENT_COMPAT, "UTF-8"); ?>"  onchange="if (jQuery(this).val()!='' && jQuery('#ap<?php echo $ntU; ?>Pass<?php echo esc_attr($ii); ?>').val()!=''){jQuery('#<?php echo esc_attr($nt.$ii); ?>getPgs').val(1);nxs_svSetAdv('<?php echo esc_attr($nt); ?>', '<?php echo esc_attr($ii); ?>','nxsAllAccntsDiv','<?php echo esc_attr($nt.$ii); ?>pgsList','','');} return false;"/>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -183 +183 @@
+      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
       <div style="width:100%;"><strong><?php echo $this->ntInfo['name']; ?>&nbsp;<?php _e('Password', 'social-networks-auto-poster-facebook-twitter-g'); ?>:</strong> </div><input autocomplete="false" readonly onfocus="this.removeAttribute('readonly');"  name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][uPass]" id="ap<?php echo $ntU; ?>Pass<?php echo esc_attr($ii); ?>" type="password" class="nxAccEdElem" value="<?php echo htmlentities((substr($p, 0, 5)=='n5g9a'||substr($p, 0, 5)=='g9c1a'||substr($p, 0, 5)=='b4d7s')?nsx_doDecode(substr($p, 5)):$p, ENT_COMPAT, "UTF-8"); ?>" <?php echo !empty($onchange)?'onchange="'.$onchange.'"':''; ?> /><br/><?php
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -187 +187 @@
-     <div style="width:100%;"><b id="<?php echo $nt.$fnKey.$ii;?>l" style="font-size: 14px;"><?php echo $lKey; echo $aurl; ?> </b></div><input name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][<?php echo $fnKey; ?>]" id="<?php echo $nt.$fnKey.$ii; ?>" class="nxAccEdElem" value="<?php echo htmlentities($key, ENT_COMPAT, "UTF-8"); ?>" /> 
+     // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
+     <div style="width:100%;"><b id="<?php echo $nt.$fnKey.$ii;?>l" style="font-size: 14px;"><?php echo $lKey; echo $aurl; ?> </b></div><input name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][<?php echo $fnKey; ?>]" id="<?php echo $nt.$fnKey.$ii; ?>" class="nxAccEdElem" value="<?php echo htmlentities($key, ENT_COMPAT, "UTF-8"); ?>" />
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -188 +188 @@
-     <div style="width:100%;"><b id="<?php echo $nt.$fnSec.$ii;?>l" style="font-size: 14px;"><?php echo $lSec; ?>:</b></div><input type="password" autocomplete="false" readonly onfocus="this.removeAttribute('readonly');"  name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][<?php echo $fnSec; ?>]" id="<?php echo $nt.$fnSec.$ii; ?>" class="nxAccEdElem" value="<?php echo htmlentities($sec, ENT_COMPAT, "UTF-8"); ?>" /><?php               
+     // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
+     <div style="width:100%;"><b id="<?php echo $nt.$fnSec.$ii;?>l" style="font-size: 14px;"><?php echo $lSec; ?>:</b></div><input type="password" autocomplete="false" readonly onfocus="this.removeAttribute('readonly');"  name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][<?php echo $fnSec; ?>]" id="<?php echo $nt.$fnSec.$ii; ?>" class="nxAccEdElem" value="<?php echo htmlentities($sec, ENT_COMPAT, "UTF-8"); ?>" /><?php
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -191 +191 @@
+      // FIX: esc_html( $lbl )   /* or esc_attr / wp_kses_post depending on context */
       <div style="width:100%;"><strong><?php echo $lbl; ?>:</strong><i><?php  echo $subLbl; ?></i></div><input name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][<?php echo $fn; ?>]" class="nxAccEdElem" value="<?php echo htmlentities($val, ENT_COMPAT, "UTF-8"); ?>" /><br/><?php
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -195 +195 @@
+        // FIX: esc_html( $l )   /* or esc_attr / wp_kses_post depending on context */
         <div style="width:100%;"><b style="font-size: 15px;"><?php echo $l; ?>:</b> (<a href="#" id="msgFrmt<?php echo esc_attr($nt.$ii); ?>HintInfo" onclick="nxs_showHideFrmtInfo('<?php echo $fn.$nt.$ii; ?>'); return false;"><?php _e('Show format info', 'nxs_snap'); ?></a>)</div>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -196 +196 @@
+        // FIX: esc_html( $fn )   /* or esc_attr / wp_kses_post depending on context */
         <textarea cols="150" rows="3" id="nxsF<?php echo $fn.$nt.$ii; ?>" name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][<?php echo $fn; ?>]" class="nxAccEdElem" onfocus="jQuery('#nxsF<?php echo $fn.$nt.$ii; ?>').attr('rows', 6); nxs_showFrmtInfo('<?php echo $fn.$nt.$ii; ?>');"><?php echo htmlentities($val, ENT_COMPAT, "UTF-8"); ?></textarea> <?php nxs_doShowHint($fn.$nt.$ii); ?><br/>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -201 +201 @@
+        // FIX: esc_html( $l )   /* or esc_attr / wp_kses_post depending on context */
         <div style="width:100%;"><b style="font-size: 15px;"><?php echo $l; ?>:</b> </div><input name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][<?php echo $fn; ?>]" id="<?php echo esc_attr($nt.$ii); ?>SNAPformatT" class="nxAccEdElem" value="<?php echo htmlentities($val, ENT_COMPAT, "UTF-8"); ?>" onfocus="nxs_showFrmtInfo('msgFrmtT<?php echo esc_attr($nt.$ii); ?>');" /><?php nxs_doShowHint("msgFrmtT".$nt.$ii); ?>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -209 +209 @@
+          // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
           <input name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][msgTFormat]" id="<?php echo esc_attr($nt.$ii); ?>SNAPformatT" class="nxsEdElem" data-ii="<?php echo esc_attr($ii); ?>" data-nt="<?php echo esc_attr($nt); ?>" style="width: 95%;max-width: 610px;" value="<?php echo htmlentities($msgTFormat, ENT_COMPAT, "UTF-8"); ?>" onfocus="nxs_showFrmtInfo('msgFrmtT<?php echo esc_attr($nt.$ii); ?>');" /><?php nxs_doShowHint("msgFrmtT".$nt.$ii); ?><?php nxs_doShowHint("msgFrmtT".$nt.$ii); ?>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -216 +216 @@
+          // FIX: esc_html( $nt )   /* or esc_attr / wp_kses_post depending on context */
           <textarea cols="150" rows="2" id="<?php echo esc_attr($nt.$ii); ?>msgFormat" name="<?php echo esc_attr($nt); ?>[<?php echo esc_attr($ii); ?>][msgFormat]" class="nxsEdElem" data-ii="<?php echo esc_attr($ii); ?>" data-nt="<?php echo esc_attr($nt); ?>" style="width:95%;max-width: 610px;" onfocus="jQuery('#<?php echo esc_attr($nt.$ii); ?>msgFormat').attr('rows', 4); jQuery('.nxs_FRMTHint').hide();nxs_showFrmtInfo('msgFormat<?php echo esc_attr($nt.$ii); ?>');"><?php echo $msgFormat; ?></textarea> <?php nxs_doShowHint("msgFormat".$nt.$ii); ?>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -333 +333 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <div class="nxsEdNTLineHeader" data-nt="<?php echo $this->ntInfo['lcode']; ?>" data-ii="<?php echo esc_attr($ii); ?>" style="background-color: #F0F0F0; padding-top: 4px; padding-right: 10px; padding: 5px; margin-top: 3px; border: 1px solid #E0E0E0; ">
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -335 +335 @@
-        <input value="0" name="<?php echo $this->ntInfo['lcode']; ?>[<?php echo esc_attr($ii); ?>][do]" type="hidden" />          <?php // prr($post); var_dump($pbo['do']); ?>  
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+        <input value="0" name="<?php echo $this->ntInfo['lcode']; ?>[<?php echo esc_attr($ii); ?>][do]" type="hidden" />          <?php // prr($post); var_dump($pbo['do']); ?>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:338` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -338 +338 @@
-            <input type="radio" id="rbtn<?php echo $this->ntInfo['lcode'].$ii; ?>" value="2" name="<?php echo $this->ntInfo['lcode']; ?>[<?php echo esc_attr($ii); ?>][do]" checked="checked" class="nxs_acctcb" data-fltinfo="<?php echo $fltInfo; ?>" /> 
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+            <input type="radio" id="rbtn<?php echo $this->ntInfo['lcode'].$ii; ?>" value="2" name="<?php echo $this->ntInfo['lcode']; ?>[<?php echo esc_attr($ii); ?>][do]" checked="checked" class="nxs_acctcb" data-fltinfo="<?php echo $fltInfo; ?>" />
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:341` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -341 +341 @@
-            <input value="1" name="<?php echo $this->ntInfo['lcode']; ?>[<?php echo esc_attr($ii); ?>][do]" type="checkbox" class="nxs_acctcb nxs_acctcb<?php echo $this->ntInfo['lcode']; ?>" <?php if ((int)$pbo['do'] > 0) echo "checked"; ?> />             
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+            <input value="1" name="<?php echo $this->ntInfo['lcode']; ?>[<?php echo esc_attr($ii); ?>][do]" type="checkbox" class="nxs_acctcb nxs_acctcb<?php echo $this->ntInfo['lcode']; ?>" <?php if ((int)$pbo['do'] > 0) echo "checked"; ?> />
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -352 +352 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 <a id="do<?php echo $this->ntInfo['code'].$ii; ?>AG" href="#" class="nxsEdNTLineShowSettings" data-nt="<?php echo $this->ntInfo['lcode']; ?>" data-ii="<?php echo esc_attr($ii); ?>"><?php echo !empty($pbo['do'])?'[Hide Settings]':'[Show Settings]'; ?></a>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:365` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -365 +365 @@
-                <span style="padding-top: 4px; padding-right: 10px;"><a class="showListOfPostsXX" <?php if (!empty($pHst)&& !empty($pHst[$nt][$ii]) ) {?> data-qid="#XpstdDiv<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" <?php } ?> id="pstd<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" style="font-size: 11px;" href="<?php echo (!empty($pMeta[$ii]['postURL']))?$pMeta[$ii]['postURL']:'#'; ?>" target="_blank"><?php 
+                // FIX: esc_html( $pHst )   /* or esc_attr / wp_kses_post depending on context */
+                <span style="padding-top: 4px; padding-right: 10px;"><a class="showListOfPostsXX" <?php if (!empty($pHst)&& !empty($pHst[$nt][$ii]) ) {?> data-qid="#XpstdDiv<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" <?php } ?> id="pstd<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" style="font-size: 11px;" href="<?php echo (!empty($pMeta[$ii]['postURL']))?$pMeta[$ii]['postURL']:'#'; ?>" target="_blank"><?php
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -368 +368 @@
+                 // FIX: esc_html( $ntU )   /* or esc_attr / wp_kses_post depending on context */
                  <div style="display: none" id="XpstdDiv<?php echo $ntU; ?><?php echo esc_attr($ii); ?>"> <?php
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -378 +378 @@
-            <a class="nxsPostNowBtn" data-nt="<?php echo $ntU; ?>" data-ii="<?php echo esc_attr($ii); ?>" data-ntname="<?php echo $ntName; ?>" data-pid="<?php echo $post->ID; ?>" style="font-size: 14px; font-weight: bold;" href="#" onclick="return false;">[<?php 
+            // FIX: esc_html( $ntU )   /* or esc_attr / wp_kses_post depending on context */
+            <a class="nxsPostNowBtn" data-nt="<?php echo $ntU; ?>" data-ii="<?php echo esc_attr($ii); ?>" data-ntname="<?php echo $ntName; ?>" data-pid="<?php echo $post->ID; ?>" style="font-size: 14px; font-weight: bold;" href="#" onclick="return false;">[<?php
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -391 +391 @@
-            <a id="do<?php echo $this->ntInfo['code'].$ii; ?>AG" href="#" style="font-size: 11px;" onclick="doGetHideNTBlock('<?php echo esc_attr($this->ntInfo['code']);?>' , '<?php echo esc_attr($ii); ?>');return false;">[<?php  _e('Options', 'social-networks-auto-poster-facebook-twitter-g'); ?>]</a>&nbsp;&nbsp;                      
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+            <a id="do<?php echo $this->ntInfo['code'].$ii; ?>AG" href="#" style="font-size: 11px;" onclick="doGetHideNTBlock('<?php echo esc_attr($this->ntInfo['code']);?>' , '<?php echo esc_attr($ii); ?>');return false;">[<?php  _e('Options', 'social-networks-auto-poster-facebook-twitter-g'); ?>]</a>&nbsp;&nbsp;
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -393 +393 @@
-            <a href="#" style="font-weight: bold;font-size: 11px;" onclick="doDelAcct('<?php echo $this->ntInfo['lcode']; ?>', '<?php echo esc_attr($ii); ?>', '<?php if (isset($pbo['bgBlogID'])) echo $pbo['nName']; ?>');return false;">[<?php  _e('Post', 'social-networks-auto-poster-facebook-twitter-g'); ?>]</a>&nbsp;&nbsp;          
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+            <a href="#" style="font-weight: bold;font-size: 11px;" onclick="doDelAcct('<?php echo $this->ntInfo['lcode']; ?>', '<?php echo esc_attr($ii); ?>', '<?php if (isset($pbo['bgBlogID'])) echo $pbo['nName']; ?>');return false;">[<?php  _e('Post', 'social-networks-auto-poster-facebook-twitter-g'); ?>]</a>&nbsp;&nbsp;
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -395 +395 @@
-             <?php  if (is_array($pMeta) && isset($pMeta[$ii]) && is_array($pMeta[$ii]) && !empty($pMeta[$ii]['pgID'])) { ?> <span style="padding-top: 4px; padding-right: 10px;"><a class="showListOfPostsX" data-jXboxbtid="XpstdDiv<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" id="pstd<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" style="font-size: 11px;" href="<?php echo $pMeta[$ii]['postURL'];  ?>" target="_blank"><?php 
+             // FIX: esc_html( $pMeta )   /* or esc_attr / wp_kses_post depending on context */
+             <?php  if (is_array($pMeta) && isset($pMeta[$ii]) && is_array($pMeta[$ii]) && !empty($pMeta[$ii]['pgID'])) { ?> <span style="padding-top: 4px; padding-right: 10px;"><a class="showListOfPostsX" data-jXboxbtid="XpstdDiv<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" id="pstd<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" style="font-size: 11px;" href="<?php echo $pMeta[$ii]['postURL'];  ?>" target="_blank"><?php
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -398 +398 @@
-              <div style="display: none" id="XpstdDiv<?php echo $ntU; ?><?php echo esc_attr($ii); ?>">        
+              // FIX: esc_html( $ntU )   /* or esc_attr / wp_kses_post depending on context */
+              <div style="display: none" id="XpstdDiv<?php echo $ntU; ?><?php echo esc_attr($ii); ?>">
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -399 +399 @@
+          // FIX: esc_html( $ntU )   /* or esc_attr / wp_kses_post depending on context */
           <a id="pstd<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" style="font-size: 10px;" href="<?php echo $pMeta[$ii]['postURL'];  ?>" target="_blank"><?php printf( __( 'Posted on', 'nxs_snap' ), $ntName); ?>  <?php echo (isset($pMeta[$ii]['pDate']) && $pMeta[$ii]['pDate']!='')?(nxs_adjTime($pMeta[$ii]['pDate'])):""; ?></a>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -399 +399 @@
+          // FIX: esc_html( $ntU )   /* or esc_attr / wp_kses_post depending on context */
           <a id="pstd<?php echo $ntU; ?><?php echo esc_attr($ii); ?>" style="font-size: 10px;" href="<?php echo $pMeta[$ii]['postURL'];  ?>" target="_blank"><?php printf( __( 'Posted on', 'nxs_snap' ), $ntName); ?>  <?php echo (isset($pMeta[$ii]['pDate']) && $pMeta[$ii]['pDate']!='')?(nxs_adjTime($pMeta[$ii]['pDate'])):""; ?></a>
```

### ⚫ XSS — `inc/nxs_class_ntlist.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_ntlist.php
+++ b/inc/nxs_class_ntlist.php
@@ -424 +424 @@
+        // FIX: esc_html( $ii )   /* or esc_attr / wp_kses_post depending on context */
         <input style="margin: 6px;" onclick="return false;" type="button" data-ii="<?php echo esc_attr($ii); ?>" data-pid="<?php echo $post->ID; ?>" data-nt="<?php echo $this->ntInfo['lcode']; ?>" class="button riTo_button" value="<?php _e('Import Comments/Replies', 'nxs_snap') ?>" />
```

### ⚫ XSS — `inc/nxs_class_snap.php:1591` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_snap.php
+++ b/inc/nxs_class_snap.php
@@ -1591 +1591 @@
+            // FIX: esc_html( $_REQUEST['nxs_qpost'] )   /* or esc_attr / wp_kses_post depending on context */
             if (is_array($_REQUEST['nxs_qpost'])) foreach ($_REQUEST['nxs_qpost'] as $qp) { $qp = sanitize_key($qp);  wp_delete_post($qp, true); }     $url = nxs_get_admin_url().'admin.php?page=nxssnap-post';    echo '<script type="text/javascript">parent.location.replace(\''.$url.'\');</script>'; die();
```

### ⚫ XSS — `inc/nxs_class_snap.php:1591` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_class_snap.php
+++ b/inc/nxs_class_snap.php
@@ -1591 +1591 @@
+            // FIX: esc_html( $_REQUEST['nxs_qpost'] )   /* or esc_attr / wp_kses_post depending on context */
             if (is_array($_REQUEST['nxs_qpost'])) foreach ($_REQUEST['nxs_qpost'] as $qp) { $qp = sanitize_key($qp);  wp_delete_post($qp, true); }     $url = nxs_get_admin_url().'admin.php?page=nxssnap-post';    echo '<script type="text/javascript">parent.location.replace(\''.$url.'\');</script>'; die();
```

### ⚫ XSS — `inc/nxs_functions_adv.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -18 +18 @@
+  // FIX: esc_html( $_POST['nxsact'] )   /* or esc_attr / wp_kses_post depending on context */
   if ($_POST['nxsact']=='delNTAcc' && isset($_POST['id'])) { $indx = (int)$_POST['id']; unset($networks[$_POST['nt']][$indx]); $nxs_SNAP->saveNetworksOptions($networks); die('OK'); }
```

### ⚫ XSS — `inc/nxs_functions_adv.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -51 +51 @@
-    $out = array('title'=>$post->post_title, 'text'=>$post->post_content, 'postType'=>$or['postType'], 'imgURL'=>$or['imgURL'], 'linkURL'=>$or['linkURL'], 'nts'=>nxs_showNetworksList($networks, !empty($or['nts'])?$or['nts']:''), 'oldResults'=>$outTxt); echo json_encode($out); die();      
+    // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
+    $out = array('title'=>$post->post_title, 'text'=>$post->post_content, 'postType'=>$or['postType'], 'imgURL'=>$or['imgURL'], 'linkURL'=>$or['linkURL'], 'nts'=>nxs_showNetworksList($networks, !empty($or['nts'])?$or['nts']:''), 'oldResults'=>$outTxt); echo json_encode($out); die();
```

### ⚫ XSS — `inc/nxs_functions_adv.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -51 +51 @@
-    $out = array('title'=>$post->post_title, 'text'=>$post->post_content, 'postType'=>$or['postType'], 'imgURL'=>$or['imgURL'], 'linkURL'=>$or['linkURL'], 'nts'=>nxs_showNetworksList($networks, !empty($or['nts'])?$or['nts']:''), 'oldResults'=>$outTxt); echo json_encode($out); die();      
+    // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
+    $out = array('title'=>$post->post_title, 'text'=>$post->post_content, 'postType'=>$or['postType'], 'imgURL'=>$or['imgURL'], 'linkURL'=>$or['linkURL'], 'nts'=>nxs_showNetworksList($networks, !empty($or['nts'])?$or['nts']:''), 'oldResults'=>$outTxt); echo json_encode($out); die();
```

### ⚫ XSS — `inc/nxs_functions_adv.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -56 +56 @@
+  // FIX: esc_html( $_POST['nxsact'] )   /* or esc_attr / wp_kses_post depending on context */
   if ($_POST['nxsact']=='cancQ') { $cid = sanitize_key($_POST['cid']); global $wpdb; $wpdb->delete( $wpdb->prefix . "nxs_query" , array( 'id' => $cid ) ); echo "== OK-".esc_attr($cid); }
```

### ⚫ XSS — `inc/nxs_functions_adv.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_adv.php
+++ b/inc/nxs_functions_adv.php
@@ -116 +116 @@
+       // FIX: esc_html( $terms )   /* or esc_attr / wp_kses_post depending on context */
        foreach ($terms as $term) $termsOut[] = array('value'=>$term->term_id, 'text'=>$term->name); echo json_encode($termsOut);
```

### ⚫ XSS — `inc/nxs_functions_engine.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_engine.php
+++ b/inc/nxs_functions_engine.php
@@ -128 +128 @@
+    // FIX: esc_html( $_GET['nxs-cronrun'] )   /* or esc_attr / wp_kses_post depending on context */
     if (isset($_GET['nxs-cronrun'])) { $_GET['nxs-cronrun'] = sanitize_text_field($_GET['nxs-cronrun']); $contCron = get_option('nxs_contCron'); if ($isDebug) echo wp_kses($_GET['nxs-cronrun'],'('.$contCron.')', wp_kses_allowed_html( 'post' )); //## Manual/Forced cron request.
```

### ⚫ XSS — `inc/nxs_functions_wp.php:759` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -759 +759 @@
+    // FIX: esc_html( $isSch )   /* or esc_attr / wp_kses_post depending on context */
     nxs_addToLogN('S', '-=== New Quick Form Post '.($isSch?'Schedulled for '.sanitize_text_field($_POST['ddt']):'requested').' ===-', 'Form', count($_POST['mNts']).' Networks', sanitize_text_field(print_r($_POST['mNts'], true)));
```

### ⚫ XSS — `inc/nxs_functions_wp.php:763` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/nxs_functions_wp.php
+++ b/inc/nxs_functions_wp.php
@@ -763 +763 @@
+      // FIX: esc_html( $nxDB )   /* or esc_attr / wp_kses_post depending on context */
       $nxDB = $wpdb->insert( $wpdb->prefix . "nxs_query", $dbItem );  $lid = $wpdb->insert_id; echo '<br/>Post ID: '.$lid.'. Schedulled for '.esc_html(sanitize_text_field($_POST['ddt']));
```

---

```
======================================
Round Summary

Target:          social-networks-auto-poster-facebook-twitter-g
Version:         4.4.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      71  FalsePositives(x-verified): 66
Root Cause:      function importComments($options='', $postID='', $po='', $fbID='') { $ci = 0; if
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
