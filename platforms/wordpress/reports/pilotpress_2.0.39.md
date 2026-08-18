# Vulnerability Scan Report — `pilotpress` v2.0.39

- Generated: 2026-08-18 00:47:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `33d466809d26d54d86ec46e7f8fefbbf00a90d301a1058afdd16ee339afd302f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🔶 axis_review | 4 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `pilotpress.php:1668` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1668 +1668 @@
+            // FIX: esc_html( $return["report"] )   /* or esc_attr / wp_kses_post depending on context */
             echo($return["report"]);
```

### 🟠 XSS — `pilotpress.php:1677` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1677 +1677 @@
+            // FIX: esc_html( $return["update"] )   /* or esc_attr / wp_kses_post depending on context */
             echo($return["update"]);
```

### 🟠 XSS — `pilotpress.php:1730` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1730 +1730 @@
+                // FIX: esc_html( $api_result["code"] )   /* or esc_attr / wp_kses_post depending on context */
                 echo html_entity_decode($api_result["code"],ENT_COMPAT,"UTF-8");
```

### 🟠 XSS — `pilotpress.php:1753` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1753 +1753 @@
+                // FIX: esc_html( $api_result["code"] )   /* or esc_attr / wp_kses_post depending on context */
                 echo $api_result["code"];
```

### 🟠 HEADER_INJECTION — `pilotpress.php:2421` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -2421 +2421 @@
+                            // FIX: strip CR/LF and sanitize before header( $api_result["contact_id"] )
                             setcookie("contact_id", $api_result["contact_id"], (time() + 2419200), COOKIEPATH, $cookie_domain, false); //1 month
```

### 🟠 HEADER_INJECTION — `pilotpress.php:2460` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -2460 +2460 @@
+                            // FIX: strip CR/LF and sanitize before header( $session_id )
                             setcookie("sess_", $session_id, (time() + 2419200), COOKIEPATH, $cookie_domain, false);
```

### 🟢 PRIVILEGE_ESCALATION — `pilotpress.php:2348` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -2348 +2348 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 wp_update_user($update);
```

### 🟢 OPEN_REDIRECT — `pilotpress.php:4516` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $url)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -4516 +4516 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 return wp_redirect($url);
```

### 🔵 OPTIONS_WRITE — `pilotpress.php:284` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -284 +284 @@
+                                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                                 update_option("pilotpress_api_version" , $api_result["pilotpress_api_version"]);
```

### 🔵 PRIVILEGE_ESCALATION — `pilotpress.php:1712` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_insert_user_role, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1712 +1712 @@
+                        // FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
                         wp_update_user(array("ID" => $current_user->ID, "nickname" => self::validatePostVar($_POST["username"], "string"), "display_name" => self::validatePostVar($_POST["username"], "string")));
```

### 🔵 PRIVILEGE_ESCALATION — `pilotpress.php:1716` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_insert_user_role, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1716 +1716 @@
+                    // FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
                     wp_update_user(array("ID" => $current_user->ID, "user_pass" => self::validatePostVar($_POST["password"], "string")));
```

### 🔵 XSS — `pilotpress.php:1720` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1720 +1720 @@
+                // FIX: esc_html( $return["update"] )   /* or esc_attr / wp_kses_post depending on context */
                 echo($return["update"]);
```

### 🔶 XSS — `ping.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=pilotpress-settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `ping.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=pilotpress-settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `ping.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=pilotpress-settings)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `pilotpress.php:1673` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_aff_details is [NO-GUARD | HIGH] with guard=wp_ajax_pp_update_aff_details and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `pilotpress.php:1174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1174 +1174 @@
+            // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode($data);
```

### ⚫ SQLI — `pilotpress.php:1708` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pilotpress.php
+++ b/pilotpress.php
@@ -1708 +1708 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     $wpdb->query($wpdb->prepare("UPDATE {$wpdb->users} SET `user_login` = %s WHERE `ID` = %d", self::validatePostVar($_POST['username'], "string"), $current_user->ID));
```

---

```
======================================
Round Summary

Target:          pilotpress
Version:         2.0.39
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 2
Root Cause:      echo($return["report"]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
