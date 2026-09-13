# Vulnerability Scan Report — `the-events-calendar` v6.17.4.1

- Generated: 2026-09-13 22:42:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `95045b911b92a11e5e45dc2064fe1e6609cfb538f61616ce9188dd527ba7b037`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 8 |
| 🟣 authz_review | 1 |
| 🧭 sweep_review | 15 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `common/src/Tribe/Settings.php:1392` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches add_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/common/src/Tribe/Settings.php
+++ b/common/src/Tribe/Settings.php
@@ -1392 +1392 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		add_option( 'tribe_settings_sent_data', $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
```

### 🟢 RCE — `common/src/Tribe/Ajax/Dropdown.php:290` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/common/src/Tribe/Ajax/Dropdown.php
+++ b/common/src/Tribe/Ajax/Dropdown.php
@@ -290 +290 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 $data = call_user_func_array(
```

### 🔵 XSS — `src/Tribe/Main.php:3343` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Main.php
+++ b/src/Tribe/Main.php
@@ -3343 +3343 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo $this->verify_unique_name( $_REQUEST['name'], $_REQUEST['type'] );
```

### ⚪ OPEN_REDIRECT — `src/Tribe/Aggregator/Tabs/New.php:715` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Aggregator/Tabs/New.php
+++ b/src/Tribe/Aggregator/Tabs/New.php
@@ -715 +715 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $url_map[ $type ], home_url() ) )
 		wp_redirect( $url_map[ $type ] );
```

### ⚪ CONTENT_DELETE — `src/Tribe/Ignored_Events.php:858` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Ignored_Events.php
+++ b/src/Tribe/Ignored_Events.php
@@ -858 +858 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				return wp_delete_post( $post->ID, true );
```

### ⚪ CONTENT_DELETE — `src/Tribe/Ignored_Events.php:883` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Ignored_Events.php
+++ b/src/Tribe/Ignored_Events.php
@@ -883 +883 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				return wp_delete_post( $post->ID, true );
```

### ⚪ CONTENT_DELETE — `src/Tribe/Meta/Save.php:92` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Meta/Save.php
+++ b/src/Tribe/Meta/Save.php
@@ -92 +92 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				wp_delete_post( $preview_post_id );
```

### ⚪ SQLI — `src/Tribe/Meta/Save.php:94` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Meta/Save.php
+++ b/src/Tribe/Meta/Save.php
@@ -94 +94 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( "DELETE FROM $wpdb->postmeta WHERE `meta_key` = '$meta_key' AND `meta_value` = $preview_post_id" );
```

### 🟣 BROKEN_ACCESS_CONTROL — `common/src/Tribe/Ajax/Dropdown.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tribe_dropdown`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler route() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tribe_dropdown'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `src/Events/Custom_Tables/V1/Models/Builder.php:473` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query_result reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `src/Tribe/Meta/Save.php:94` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $preview_post_id reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `common/src/functions/template-tags/general.php:74` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `common/src/Tribe/Admin/Help_Page.php:555` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `common/src/Tribe/Tracker.php:207` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `common/src/Tribe/Tracker.php:288` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `common/src/Tribe/Tracker.php:348` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/Tribe/Aggregator/Record/Abstract.php:303` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->get_events_route_namespace() /doc -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $this->get_events_route_namespace() /doc reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Tribe\Support.php:351` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST tribe_events/v2 /(?P<key>[a-z0-9\-]+)/sysinfo/ -> sysinfo_query`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST tribe_events/v2 /(?P<key>[a-z0-9\-]+)/sysinfo/ reaches sysinfo_query() with NO authorization guard, and that path touches get_option() -> tribe() -> init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->get_events_route_namespace() /events -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $this->get_events_route_namespace() /events reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /events/(?P<id>\\d+) -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /events/(?P<id>\\d+) reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /events/by-slug/(?P<slug>[^/]+) -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /events/by-slug/(?P<slug>[^/]+) reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /venues/(?P<id>\\d+) -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /venues/(?P<id>\\d+) reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /venues/by-slug/(?P<slug>[^/]+) -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /venues/by-slug/(?P<slug>[^/]+) reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /organizers/(?P<id>\\d+) -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /organizers/(?P<id>\\d+) reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /organizers/by-slug/(?P<slug>[^/]+) -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /organizers/by-slug/(?P<slug>[^/]+) reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->get_events_route_namespace() /venues -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $this->get_events_route_namespace() /venues reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->get_events_route_namespace() /organizer -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $this->get_events_route_namespace() /organizer reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /categories -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /categories reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /categories/(?P<id>\\d+) -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /categories/(?P<id>\\d+) reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /tags -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /tags reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `common\src\Common\Configuration\Configuration.php:55` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /tags/(?P<id>\\d+) -> get`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST $namespace /tags/(?P<id>\\d+) reaches get() with NO authorization guard, and that path touches init() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/Tribe/Ignored_Events.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Ignored_Events.php
+++ b/src/Tribe/Ignored_Events.php
@@ -260 +260 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $sendback, home_url() ) )
 			wp_redirect( $sendback );
```

### ⚫ XSS — `common/src/views/promoter/auth.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/src/views/promoter/auth.php
+++ b/common/src/views/promoter/auth.php
@@ -41 +41 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( wp_login_url( $_SERVER['REQUEST_URI'] ) ); ?>">
```

### ⚫ XSS — `common/src/views/promoter/auth.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/src/views/promoter/auth.php
+++ b/common/src/views/promoter/auth.php
@@ -48 +48 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( wp_logout_url( $_SERVER['REQUEST_URI'] ) ); ?>">
```

---

```
======================================
Round Summary

Target:          the-events-calendar
Version:         6.17.4.1
Finding:         options_write via add_option
Status:          likely_true_positive
Candidates:      32  FalsePositives(x-verified): 3
Root Cause:      add_option( 'tribe_settings_sent_data', $_POST ); // phpcs:ignore WordPress.Secu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
