# Vulnerability Scan Report — `vod-infomaniak` v1.5.14

- Generated: 2026-07-24 04:18:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4fae02fd86296d0638e305b4ef47dc2d7f4adb870da7c8f94a23cf8f7fa9334b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `vod.class.php:206` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/vod.class.php
+++ b/vod.class.php
@@ -206 +206 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			die ($this->getOrSetShare($_REQUEST['sVideo'], $_REQUEST['iPlayer']));
```

### 🟠 XSS — `vod.class.php:359` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vod.class.php
+++ b/vod.class.php
@@ -359 +359 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo $this->db->insert_upload($_REQUEST['sToken'], $_REQUEST['file']);
```

### 🟢 XSS — `vod.class.php:308` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/vod.class.php
+++ b/vod.class.php
@@ -308 +308 @@
+// FIX: esc_html( $sFileID )   /* or esc_attr / wp_kses_post depending on context */
 die ($sFileID);
```

### 🟢 XSS — `vod.class.php:370` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vod.class.php
+++ b/vod.class.php
@@ -370 +370 @@
+// FIX: esc_html( $sToken )   /* or esc_attr / wp_kses_post depending on context */
 echo $sToken;
```

### 🟢 XSS — `vod.template.php:734` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $oFolder/$token)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vod.template.php
+++ b/vod.template.php
@@ -734 +734 @@
+// FIX: esc_html( $oFolder )   /* or esc_attr / wp_kses_post depending on context */
 style="vertical-align:bottom"/> <?php echo $oFolder->sName; ?>
```

### 🔵 XSS — `vod.class.php:351` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vod.class.php
+++ b/vod.class.php
@@ -351 +351 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo $this->db->insert_upload($_REQUEST['sToken'], $_REQUEST['file']);
```

## Cross-verified false positives

### ⚫ LFI — `vod_callback.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vod_callback.php
+++ b/vod_callback.php
@@ -14 +14 @@
+	// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 	$content = file_get_contents("php://input");
```

### ⚫ LFI — `vod_callback.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vod_callback.php
+++ b/vod_callback.php
@@ -106 +106 @@
+	// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 	echo esc_html(file_get_contents("php://input"));
```

### ⚫ XSS — `vod.class.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vod.class.php
+++ b/vod.class.php
@@ -254 +254 @@
-			die (json_encode(array('iTotalCounter' => $iTotalVideo,'iPage' => intval($_REQUEST['iPage']),'iLot' => $iNumberByLot)));				
+			// FIX: esc_html( $iTotalVideo )   /* or esc_attr / wp_kses_post depending on context */
+			die (json_encode(array('iTotalCounter' => $iTotalVideo,'iPage' => intval($_REQUEST['iPage']),'iLot' => $iNumberByLot)));
```

### ⚫ XSS — `vod.class.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vod.class.php
+++ b/vod.class.php
@@ -292 +292 @@
-			die (json_encode(array('state' => $aUpload->sState,'video' => $aUpload->iVideo,'uploadProgress' => $oProgress["uploadProgress"],'progress' => $iProgress,'sServerCode' => $sServerCode,'cpt' => $_REQUEST['iCounter'])));				
+			// FIX: esc_html( $aUpload )   /* or esc_attr / wp_kses_post depending on context */
+			die (json_encode(array('state' => $aUpload->sState,'video' => $aUpload->iVideo,'uploadProgress' => $oProgress["uploadProgress"],'progress' => $iProgress,'sServerCode' => $sServerCode,'cpt' => $_REQUEST['iCounter'])));
```

### ⚫ XSS — `vod.class.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vod.class.php
+++ b/vod.class.php
@@ -346 +346 @@
+			// FIX: esc_html( $aUpload )   /* or esc_attr / wp_kses_post depending on context */
 			die (json_encode(array('state' => $aUpload->sState,'video' => $aUpload->iVideo,'progress' => $iProgress,'sServerCode' => $sServerCode,'cpt' => $_REQUEST['iCounter'])));
```

### ⚫ XSS — `vod_callback.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vod_callback.php
+++ b/vod_callback.php
@@ -106 +106 @@
+	// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_html(file_get_contents("php://input"));
```

---

```
======================================
Round Summary

Target:          vod-infomaniak
Version:         1.5.14
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 6
Root Cause:      die ($this->getOrSetShare($_REQUEST['sVideo'], $_REQUEST['iPlayer']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
