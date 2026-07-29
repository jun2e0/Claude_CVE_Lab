# Vulnerability Scan Report — `popup-builder` v4.4.5

- Generated: 2026-07-29 08:10:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ab9dc2ed147dfab36b86da6b2b003155ee30e63494ba136b7567858e26f0e074`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `com/classes/Ajax.php:196` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/com/classes/Ajax.php
+++ b/com/classes/Ajax.php
@@ -196 +196 @@
+// FIX: use an allowlist; validate_file($popupClassPath) and restrict to a known base dir
 require_once($popupClassPath.$popupClassName.'.php');
```

### 🟠 LFI — `com/classes/Ajax.php:1128` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/com/classes/Ajax.php
+++ b/com/classes/Ajax.php
@@ -1128 +1128 @@
+			// FIX: use an allowlist; validate_file($_REQUEST['include']) and restrict to a known base dir
 			'post__in'       => !empty($_REQUEST['include']) ? array_map('intval', $_REQUEST['include']) : null,
```

### 🟡 SQLI — `com/classes/Actions.php:1687` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/com/classes/Actions.php
+++ b/com/classes/Actions.php
@@ -1687 +1687 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $subscribers )   /* never interpolate raw */
 $subscribers = $wpdb->get_results($query, ARRAY_A);
```

### 🟡 SQLI — `com/libs/Table.php:152` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/com/libs/Table.php
+++ b/com/libs/Table.php
@@ -152 +152 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $wpdb->get_results( $query, ARRAY_N);
```

### 🟢 LFI — `com/classes/popups/SGPopup.php:328` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $popup)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/com/classes/popups/SGPopup.php
+++ b/com/classes/popups/SGPopup.php
@@ -328 +328 @@
+// FIX: use an allowlist; validate_file($typePath) and restrict to a known base dir
 require_once($typePath.$popupClassName.'.php');
```

### 🟣 BROKEN_ACCESS_CONTROL — `com/classes/Ajax.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sgpb_send_to_open_counter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler addToCounter() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `com/classes/Ajax.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sgpb_send_to_open_counter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax addToCounter() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `com/classes/Ajax.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:change_popup_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax changePopupStatus() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `com/classes/NotificationCenter.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sgpb_dismiss_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismissNotification() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `com/classes/NotificationCenter.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sgpb_remove_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax removeNotification() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `com/classes/NotificationCenter.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sgpb_reactivate_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reactivateNotification() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `com/classes/Ajax.php:700` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/com/classes/Ajax.php
+++ b/com/classes/Ajax.php
@@ -700 +700 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $sgpb_check_existed )   /* never interpolate raw */
 				$sgpb_check_existed = $wpdb->get_row( $wpdb->prepare("SELECT id FROM $subscribersTableName WHERE email = %s AND subscriptionType = %d", $csvData[$mapping['email']], $formId), ARRAY_A);
```

### ⚫ SQLI — `com/classes/Ajax.php:712` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/com/classes/Ajax.php
+++ b/com/classes/Ajax.php
@@ -712 +712 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query( $wpdb->prepare("INSERT INTO $subscribersTableName (firstName, lastName, email, cDate, subscriptionType, status, unsubscribed, unsubscribe_token) VALUES (%s, %s, %s, %s, %d, %d, %d, %s) ", $valid_firstname, $valid_lastname, $csvData[$mapping['email']], $date, $formId, 0, 0, $unsubscribeToken) );
```

### ⚫ SQLI — `com/classes/Ajax.php:714` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/com/classes/Ajax.php
+++ b/com/classes/Ajax.php
@@ -714 +714 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query( $wpdb->prepare("INSERT INTO $subscribersTableName (firstName, lastName, email, cDate, subscriptionType, status, unsubscribed, submittedData, unsubscribe_token) VALUES (%s, %s, %s, %s, %d, %d, %d, %s, %s) ", $valid_firstname, $valid_lastname, $csvData[$mapping['email']], $date, $formId, 0, 0, '', $unsubscribeToken) );
```

---

```
======================================
Round Summary

Target:          popup-builder
Version:         4.4.5
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 3
Root Cause:      require_once($popupClassPath.$popupClassName.'.php');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
