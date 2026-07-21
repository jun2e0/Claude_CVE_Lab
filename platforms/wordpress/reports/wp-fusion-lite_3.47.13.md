# Vulnerability Scan Report — `wp-fusion-lite` v3.47.13

- Generated: 2026-07-20 15:47:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `486736adc3ea96dedc5f7d088f15644a774663edb158fe91beba2c5031637e63`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 45 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-ajax.php:37` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-ajax.php
+++ b/includes/class-ajax.php
@@ -37 +37 @@
+			// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 			$data = json_decode( file_get_contents( 'php://input' ), true ); // check JSON payload.
```

### 🟠 LFI — `includes/crms/agilecrm/class-agilecrm.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/agilecrm/class-agilecrm.php
+++ b/includes/crms/agilecrm/class-agilecrm.php
@@ -166 +166 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/autopilot/class-autopilot.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/autopilot/class-autopilot.php
+++ b/includes/crms/autopilot/class-autopilot.php
@@ -159 +159 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/bento/class-bento.php:118` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/bento/class-bento.php
+++ b/includes/crms/bento/class-bento.php
@@ -118 +118 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/convertfox/class-convertfox.php:77` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/convertfox/class-convertfox.php
+++ b/includes/crms/convertfox/class-convertfox.php
@@ -77 +77 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/convertkit/class-convertkit.php:121` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/convertkit/class-convertkit.php
+++ b/includes/crms/convertkit/class-convertkit.php
@@ -121 +121 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/convertkit/class-convertkit.php:160` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/convertkit/class-convertkit.php
+++ b/includes/crms/convertkit/class-convertkit.php
@@ -160 +160 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/copper/class-copper.php:88` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/copper/class-copper.php
+++ b/includes/crms/copper/class-copper.php
@@ -88 +88 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		if ( ! empty( file_get_contents( 'php://input' ) ) ) {
```

### 🟠 LFI — `includes/crms/copper/class-copper.php:90` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/copper/class-copper.php
+++ b/includes/crms/copper/class-copper.php
@@ -90 +90 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/copper/class-copper.php:144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/copper/class-copper.php
+++ b/includes/crms/copper/class-copper.php
@@ -144 +144 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/customer-io/class-customer-io.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/customer-io/class-customer-io.php
+++ b/includes/crms/customer-io/class-customer-io.php
@@ -180 +180 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/customerly/class-customerly.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/customerly/class-customerly.php
+++ b/includes/crms/customerly/class-customerly.php
@@ -83 +83 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/drip/class-drip.php:269` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/drip/class-drip.php
+++ b/includes/crms/drip/class-drip.php
@@ -269 +269 @@
+		// FIX: use an allowlist; validate_file($drip_payload) and restrict to a known base dir
 		$drip_payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/dynamics-365/class-dynamics-365.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/dynamics-365/class-dynamics-365.php
+++ b/includes/crms/dynamics-365/class-dynamics-365.php
@@ -180 +180 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/emailoctopus/class-emailoctopus.php:141` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/emailoctopus/class-emailoctopus.php
+++ b/includes/crms/emailoctopus/class-emailoctopus.php
@@ -141 +141 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/emercury/class-emercury.php:132` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/emercury/class-emercury.php
+++ b/includes/crms/emercury/class-emercury.php
@@ -132 +132 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/encharge/class-encharge.php:162` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/encharge/class-encharge.php
+++ b/includes/crms/encharge/class-encharge.php
@@ -162 +162 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/engage/class-engage.php:152` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/engage/class-engage.php
+++ b/includes/crms/engage/class-engage.php
@@ -152 +152 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/engagebay/class-engagebay.php:206` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/engagebay/class-engagebay.php
+++ b/includes/crms/engagebay/class-engagebay.php
@@ -206 +206 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/flexie/class-flexie.php:93` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/flexie/class-flexie.php
+++ b/includes/crms/flexie/class-flexie.php
@@ -93 +93 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/fluentcrm-rest/class-fluentcrm-rest.php:108` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/fluentcrm-rest/class-fluentcrm-rest.php
+++ b/includes/crms/fluentcrm-rest/class-fluentcrm-rest.php
@@ -108 +108 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/fluentcrm/class-fluentcrm.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/fluentcrm/class-fluentcrm.php
+++ b/includes/crms/fluentcrm/class-fluentcrm.php
@@ -139 +139 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( stripslashes( file_get_contents( 'php://input' ) ) );
```

### 🟠 LFI — `includes/crms/getresponse/class-getresponse.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/getresponse/class-getresponse.php
+++ b/includes/crms/getresponse/class-getresponse.php
@@ -100 +100 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/groundhogg-rest/class-groundhogg-rest.php:149` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/groundhogg-rest/class-groundhogg-rest.php
+++ b/includes/crms/groundhogg-rest/class-groundhogg-rest.php
@@ -149 +149 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( stripslashes( file_get_contents( 'php://input' ) ) );
```

### 🟠 LFI — `includes/crms/highlevel/class-highlevel.php:133` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/highlevel/class-highlevel.php
+++ b/includes/crms/highlevel/class-highlevel.php
@@ -133 +133 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/hubspot/class-hubspot.php:294` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/hubspot/class-hubspot.php
+++ b/includes/crms/hubspot/class-hubspot.php
@@ -294 +294 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/intercom/class-intercom.php:212` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/intercom/class-intercom.php
+++ b/includes/crms/intercom/class-intercom.php
@@ -212 +212 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/kartra/class-kartra.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/kartra/class-kartra.php
+++ b/includes/crms/kartra/class-kartra.php
@@ -97 +97 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/mailchimp/class-mailchimp.php:116` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/mailchimp/class-mailchimp.php
+++ b/includes/crms/mailchimp/class-mailchimp.php
@@ -116 +116 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/mailerlite/class-mailerlite.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/mailerlite/class-mailerlite.php
+++ b/includes/crms/mailerlite/class-mailerlite.php
@@ -177 +177 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/maropost/class-maropost.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/maropost/class-maropost.php
+++ b/includes/crms/maropost/class-maropost.php
@@ -101 +101 @@
+		// FIX: use an allowlist; validate_file($maropost_payload) and restrict to a known base dir
 		$maropost_payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/mautic/class-mautic.php:194` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/mautic/class-mautic.php
+++ b/includes/crms/mautic/class-mautic.php
@@ -194 +194 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/moosend/class-moosend.php:138` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/moosend/class-moosend.php
+++ b/includes/crms/moosend/class-moosend.php
@@ -138 +138 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = json_decode( file_get_contents( 'php://input' ), true );
```

### 🟠 LFI — `includes/crms/nationbuilder/class-nationbuilder.php:259` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/nationbuilder/class-nationbuilder.php
+++ b/includes/crms/nationbuilder/class-nationbuilder.php
@@ -259 +259 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/omnisend/class-omnisend.php:189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/omnisend/class-omnisend.php
+++ b/includes/crms/omnisend/class-omnisend.php
@@ -189 +189 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/ortto/class-ortto.php:150` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/ortto/class-ortto.php
+++ b/includes/crms/ortto/class-ortto.php
@@ -150 +150 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/pipedrive/class-pipedrive.php:219` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/pipedrive/class-pipedrive.php
+++ b/includes/crms/pipedrive/class-pipedrive.php
@@ -219 +219 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/pulsetech/class-pulsetech.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/pulsetech/class-pulsetech.php
+++ b/includes/crms/pulsetech/class-pulsetech.php
@@ -166 +166 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/salesforce/class-salesforce.php:151` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/salesforce/class-salesforce.php
+++ b/includes/crms/salesforce/class-salesforce.php
@@ -151 +151 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		$input = file_get_contents( 'php://input' );
```

### 🟠 LFI — `includes/crms/salesforce/class-salesforce.php:160` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/salesforce/class-salesforce.php
+++ b/includes/crms/salesforce/class-salesforce.php
@@ -160 +160 @@
+			// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 			wpf_log( 'error', 0, 'Invalid XML payload: ' . esc_html( file_get_contents( 'php://input' ) ) );
```

### 🟠 LFI — `includes/crms/sender/class-sender.php:175` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/sender/class-sender.php
+++ b/includes/crms/sender/class-sender.php
@@ -175 +175 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/sendinblue/class-sendinblue.php:107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/sendinblue/class-sendinblue.php
+++ b/includes/crms/sendinblue/class-sendinblue.php
@@ -107 +107 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/sendlane/class-sendlane.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/sendlane/class-sendlane.php
+++ b/includes/crms/sendlane/class-sendlane.php
@@ -84 +84 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/userengage/class-userengage.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/userengage/class-userengage.php
+++ b/includes/crms/userengage/class-userengage.php
@@ -97 +97 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟠 LFI — `includes/crms/vtiger/class-vtiger.php:127` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/crms/vtiger/class-vtiger.php
+++ b/includes/crms/vtiger/class-vtiger.php
@@ -127 +127 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = json_decode( file_get_contents( 'php://input' ) );
```

### 🟡 SSRF — `includes/admin/class-settings.php:1225` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-settings.php
+++ b/includes/admin/class-settings.php
@@ -1225 +1225 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 SSRF — `includes/admin/class-settings.php:1357` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-settings.php
+++ b/includes/admin/class-settings.php
@@ -1357 +1357 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 SSRF — `includes/admin/logging/class-log-handler.php:659` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logging/class-log-handler.php
+++ b/includes/admin/logging/class-log-handler.php
@@ -659 +659 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $context['request_uri'], $context['request_args'] );
```

### 🟡 SSRF — `includes/crms/pipedrive/class-pipedrive-admin.php:123` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/crms/pipedrive/class-pipedrive-admin.php
+++ b/includes/crms/pipedrive/class-pipedrive-admin.php
@@ -123 +123 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $this->crm->auth_url, $params );
```

### 🔵 LFI — `includes/admin/class-settings.php:3634` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-settings.php
+++ b/includes/admin/class-settings.php
@@ -3634 +3634 @@
+		// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 		$handle   = fopen( $file['tmp_name'], 'r' );
```

### ⚪ XSS — `includes/admin/class-admin-interfaces.php:482` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -482 +482 @@
+						// FIX: esc_html( $settings['lock_content'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="checkbox" type="checkbox" data-unlock="lock_posts hide_term wpf-settings-allow_tags wpf-settings-allow_tags_all wpf-redirect wpf_redirect_url" id="lock_content" name="wpf-settings[lock_content]" value="1" <?php echo checked( $settings['lock_content'], 1, false ); ?> />
```

### ⚪ XSS — `includes/admin/class-admin-interfaces.php:495` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -495 +495 @@
+						// FIX: esc_html( $settings['lock_posts'] )   /* or esc_attr / wp_kses_post depending on context */
 						id="lock_posts" name="wpf-settings[lock_posts]" value="1" <?php echo checked( $settings['lock_posts'], 1, false ); ?> />
```

### ⚪ XSS — `includes/admin/class-admin-interfaces.php:508` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -508 +508 @@
+						// FIX: esc_html( $settings['hide_term'] )   /* or esc_attr / wp_kses_post depending on context */
 						id="hide_term" name="wpf-settings[hide_term]" value="1" <?php echo checked( $settings['hide_term'], 1, false ); ?> />
```

### ⚪ XSS — `includes/admin/class-admin-interfaces.php:1140` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -1140 +1140 @@
+		// FIX: esc_html( $settings['lock_content'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input class="checkbox wpf-restrict-access-checkbox" type="checkbox" data-unlock="wpf-settings-allow_tags wpf-settings-allow_tags_all" id="wpf-lock-content" name="wpf-settings[lock_content]" value="1" ' . checked( $settings['lock_content'], 1, false ) . ' /> <label for="wpf-lock-content" class="wpf-restrict-access">';
```

### ⚪ XSS — `includes/admin/class-admin-interfaces.php:1265` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -1265 +1265 @@
+		// FIX: esc_html( $disabled )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input class="checkbox" type="checkbox" ' . disabled( $disabled, true, false ) . ' id="wpf-check-tags" name="wpf-settings[check_tags]" value="1" ' . checked( $settings['check_tags'], 1, false ) . ' />';
```

### ⚪ HEADER_INJECTION — `includes/class-auto-login.php:359` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-auto-login.php
+++ b/includes/class-auto-login.php
@@ -359 +359 @@
+		// FIX: strip CR/LF and sanitize before header( $contact_data )
 		setcookie( 'wpf_contact', wp_json_encode( $contact_data ), $expire, COOKIEPATH, COOKIE_DOMAIN );
```

### ⚪ HEADER_INJECTION — `includes/class-lead-source-tracking.php:120` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-lead-source-tracking.php
+++ b/includes/class-lead-source-tracking.php
@@ -120 +120 @@
+			// FIX: strip CR/LF and sanitize before header( $leadsource_cookie_name )
 			setcookie( $leadsource_cookie_name, wp_json_encode( $cookie_data ), time() + DAY_IN_SECONDS * 90, COOKIEPATH, COOKIE_DOMAIN );
```

### ⚪ HEADER_INJECTION — `includes/class-lead-source-tracking.php:136` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-lead-source-tracking.php
+++ b/includes/class-lead-source-tracking.php
@@ -136 +136 @@
+				// FIX: strip CR/LF and sanitize before header( $ref_cookie_name )
 				setcookie( $ref_cookie_name, wp_json_encode( $cookie_data ), time() + DAY_IN_SECONDS * 90, COOKIEPATH, COOKIE_DOMAIN );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-batch.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpf_batch_init`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax batch_init() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-settings.php:138` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edd_activate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax edd_activate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-settings.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edd_deactivate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax edd_deactivate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/admin/logging/class-log-handler.php:645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logging/class-log-handler.php
+++ b/includes/admin/logging/class-log-handler.php
@@ -645 +645 @@
+// FIX: json_decode($context) OR unserialize($context, ['allowed_classes' => false])
 $context = maybe_unserialize( $log->context );
```

### ⚫ SSRF — `includes/crms/dynamics-365/class-dynamics-365-admin.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/crms/dynamics-365/class-dynamics-365-admin.php
+++ b/includes/crms/dynamics-365/class-dynamics-365-admin.php
@@ -120 +120 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://login.microsoftonline.com/common/oauth2/token/', $params );
```

### ⚫ XSS — `includes/admin/class-admin-interfaces.php:550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -550 +550 @@
+						// FIX: esc_html( $settings['lock_content'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input <?php echo ( $settings['lock_content'] == 1 ? '' : ' disabled' ); ?> type="text" id="wpf_redirect_url" name="wpf-settings[redirect_url]" value="<?php echo esc_url( $settings['redirect_url'] ); ?>" />
```

### ⚫ XSS — `includes/admin/class-admin-interfaces.php:1162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -1162 +1162 @@
+		// FIX: esc_html( $settings['lock_content'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p class="wpf-required-tags-select"><label' . ( $settings['lock_content'] ? '' : ' class="disabled"' ) . ' for="wpf-allow-tags"><small>' . esc_html__( 'Required tags (any)', 'wp-fusion-lite' ) . ':</small>';
```

### ⚫ XSS — `includes/admin/class-admin-interfaces.php:1178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -1178 +1178 @@
+		// FIX: esc_html( $settings['lock_content'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p class="wpf-required-tags-select"><label' . ( $settings['lock_content'] ? '' : ' class="disabled"' ) . ' for="wpf-allow-tags-all"><small>' . esc_html__( 'Required tags (all)', 'wp-fusion-lite' ) . ':</small>';
```

### ⚫ XSS — `includes/admin/class-admin-interfaces.php:1242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -1242 +1242 @@
+			// FIX: esc_html( $settings['redirect'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="' . esc_attr( $settings['redirect'] ) . '" selected>' . esc_html( $title ) . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-interfaces.php:1314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -1314 +1314 @@
+		// FIX: esc_html( $settings['apply_delay'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="text" id="wpf-apply-delay" name="wpf-settings[apply_delay]" value="' . (int) $settings['apply_delay'] . '" size="15" />';
```

### ⚫ XSS — `includes/admin/class-admin-interfaces.php:1339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -1339 +1339 @@
+			// FIX: esc_html( $settings['apply_children'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<p><input class="checkbox" type="checkbox" id="wpf-apply-children" name="wpf-settings[apply_children]" value="1" ' . checked( $settings['apply_children'], 1, false ) . ' /> Apply these settings to ' . esc_html( count( $children ) ) . ' children</p>';
```

### ⚫ XSS — `includes/admin/class-admin-interfaces.php:1601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-interfaces.php
+++ b/includes/admin/class-admin-interfaces.php
@@ -1601 +1601 @@
+		// FIX: esc_html( $settings['message'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<textarea name="wpf-settings[message]" id="wpf-settings-message" rows="6">' . wp_kses_post( $settings['message'] ) . '</textarea>';
```

### ⚫ XSS — `includes/admin/logging/class-log-handler.php:730` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logging/class-log-handler.php
+++ b/includes/admin/logging/class-log-handler.php
@@ -730 +730 @@
+						// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="hidden" name="' . esc_attr( $param ) . '" value="' . esc_attr( $_REQUEST[ $param ] ) . '">';
```

### ⚫ XSS — `includes/admin/logging/class-log-table-list.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logging/class-log-table-list.php
+++ b/includes/admin/logging/class-log-table-list.php
@@ -428 +428 @@
+		// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="text" placeholder="' . esc_attr__( 'Search Logs', 'wp-fusion-lite' ) . '" name="s" value="' . ( isset( $_REQUEST['s'] ) ? esc_attr( $_REQUEST['s'] ) : '' ) . '" />';
```

### ⚫ XSS — `includes/admin/logging/class-log-table-list.php:577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logging/class-log-table-list.php
+++ b/includes/admin/logging/class-log-table-list.php
@@ -577 +577 @@
+				// FIX: esc_html( $_GET['startdate'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input placeholder="<?php esc_attr_e( 'Start date', 'wp-fusion-lite' ); ?>" name="startdate" id="start-date" type="date" value="<?php echo esc_attr( $_GET['startdate'] ); ?>" />
```

### ⚫ XSS — `includes/admin/logging/class-log-table-list.php:585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logging/class-log-table-list.php
+++ b/includes/admin/logging/class-log-table-list.php
@@ -585 +585 @@
+				// FIX: esc_html( $_GET['enddate'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input placeholder="<?php esc_attr_e( 'End date', 'wp-fusion-lite' ); ?>" name="enddate" id="end-date" type="date" value="<?php echo esc_attr( $_GET['enddate'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-fusion-lite
Version:         3.47.13
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      61  FalsePositives(x-verified): 13
Root Cause:      $data = json_decode( file_get_contents( 'php://input' ), true ); // check JSON p
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
