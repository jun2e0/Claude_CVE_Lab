# Vulnerability Scan Report — `db-access-adminer` v3.1.0

- Generated: 2026-08-03 06:27:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f980cd199ae1ff0398553f495840c65161cfd410d1fa79fafe651340d675e0d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 56 |
| 🟡 likely_true_positive_semgrep | 10 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 138 |
| ⚫ likely_false_positive | 22 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `adminer.php:680` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -680 +680 @@
+		// FIX: strip CR/LF and sanitize before header( $identifier )
 		header("Content-Disposition: attachment; filename=" . adminer()->dumpFilename($identifier) . ".$return" . ($output != "file" && preg_match('~^[0-9a-z]+$~', $output) ? ".$output" : ""));
```

### 🟠 XSS — `adminer.php:701` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -701 +701 @@
+	// FIX: esc_html( $_POST["format"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo implode(($_POST["format"] == "csv" ? "," : ($tsv ? "\t" : ";")), $row) . "\r\n";
```

### 🟠 XSS — `adminer.php:1121` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1121 +1121 @@
+	// FIX: esc_html( $_GET["username"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo input_hidden("username", $_GET["username"]);
```

### 🟠 XSS — `adminer.php:1184` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $autofocus/$function)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1184 +1184 @@
+		// FIX: esc_html( $functions[""] )   /* or esc_attr / wp_kses_post depending on context */
 		echo h($functions[""]) . "<td>" . adminer()->editInput($table, $field, $attrs, $value);
```

### 🟠 XSS — `adminer.php:1195` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $autofocus/$function)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1195 +1195 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo $input;
```

### 🟠 XSS — `adminer.php:1200` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $autofocus/$function)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1200 +1200 @@
+			// FIX: esc_html( $attrs )   /* or esc_attr / wp_kses_post depending on context */
 			echo enum_input("checkbox", $attrs, $field, (is_string($value) ? explode(",", $value) : $value));
```

### 🟠 XSS — `adminer.php:1204` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $autofocus/$function)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1204 +1204 @@
+			// FIX: esc_html( $attrs )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<textarea$attrs cols='50' rows='12' class='jush-js'>" . h($value) . '</textarea>';
```

### 🟠 XSS — `adminer.php:1212` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $autofocus/$function)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1212 +1212 @@
+			// FIX: esc_html( $attrs )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<textarea$attrs>" . h($value) . '</textarea>';
```

### 🟠 XSS — `adminer.php:1231` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $autofocus/$function)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1231 +1231 @@
+		// FIX: esc_html( $table )   /* or esc_attr / wp_kses_post depending on context */
 		echo adminer()->editHint($table, $field, $value);
```

### 🟠 XSS — `adminer.php:1376` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1376 +1376 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<td class='function'><td>" . select_value($value, '', $field, null);
```

### 🟠 XSS — `adminer.php:1433` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1433 +1433 @@
+	// FIX: esc_html( $_POST["referer"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo input_hidden("referer", (isset($_POST["referer"]) ? $_POST["referer"] : $_SERVER["HTTP_REFERER"]));
```

### 🟠 XSS — `adminer.php:16536` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16536 +16536 @@
+		// FIX: esc_html( $_GET["username"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo adminer()->loginFormField('username', '<tr><th>' . lang(27) . '<td>', '<input name="auth[username]" id="username" autofocus value="' . h($_GET["username"]) . '" autocomplete="username" autocapitalize="off">');
```

### 🟠 XSS — `adminer.php:16538` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16538 +16538 @@
+		// FIX: esc_html( $_GET["db"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo adminer()->loginFormField('db', '<tr><th>' . lang(29) . '<td>', '<input name="auth[db]" value="' . h($_GET["db"]) . '" autocapitalize="off">');
```

### 🟠 XSS — `adminer.php:16541` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16541 +16541 @@
+		// FIX: esc_html( $_COOKIE["adminer_permanent"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo checkbox("auth[permanent]", 1, $_COOKIE["adminer_permanent"], lang(31)) . "\n";
```

### 🟠 XSS — `adminer.php:16607` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16607 +16607 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo " <a href='" . h(ME) . "$key=" . urlencode($name) . ($key == "edit" ? $set : "") . "'" . bold(isset($_GET[$key])) . ">$val</a>";
```

### 🟠 XSS — `adminer.php:16798` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16798 +16798 @@
+			// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div>" . (driver()->functions || driver()->grouping ? html_select("columns[$i][fun]", array(-1 => "") + array_filter(array(lang(46) => driver()->functions, lang(47) => driver()->grouping)), $val["fun"])
```

### 🟠 XSS — `adminer.php:16817` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16817 +16817 @@
+				// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 				echo " <input type='search' name='fulltext[$i]' value='" . h(idx($_GET["fulltext"], $i)) . "'>";
```

### 🟠 XSS — `adminer.php:16819` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16819 +16819 @@
+				// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 				echo (JUSH == 'sql' ? checkbox("boolean[$i]", 1, isset($_GET["boolean"][$i]), "BOOL") : '');
```

### 🟠 XSS — `adminer.php:16833` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16833 +16833 @@
+				// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 				echo html_select("where[$i][op]", adminer()->operators(), $val["op"], $change_next);
```

### 🟠 XSS — `adminer.php:16834` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16834 +16834 @@
+				// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<input type='search' name='where[$i][val]' value='" . h($val["val"]) . "'>";
```

### 🟠 XSS — `adminer.php:16852` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16852 +16852 @@
+				// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<div>" . select_input(" name='order[$i]'", $columns, $val, "selectFieldChange");
```

### 🟠 XSS — `adminer.php:16853` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16853 +16853 @@
+				// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 				echo checkbox("desc[$i]", 1, isset($_GET["desc"][$key]), lang(51)) . "</div>\n";
```

### 🟠 XSS — `adminer.php:17211` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17211 +17211 @@
+				// FIX: esc_html( $create )   /* or esc_attr / wp_kses_post depending on context */
 				echo "$create;\n\n";
```

### 🟠 XSS — `adminer.php:17358` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17358 +17358 @@
+		// FIX: esc_html( $_GET["ns"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p class="links">' . ($_GET["ns"] == "" && support("database") ? '<a href="' . h(ME) . 'database=">' . lang(59) . "</a>\n" : "");
```

### 🟠 XSS — `adminer.php:17359` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17359 +17359 @@
+		// FIX: esc_html( $_GET["ns"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo (support("scheme") ? "<a href='" . h(ME) . "scheme='>" . ($_GET["ns"] != "" ? lang(60) : lang(61)) . "</a>\n" : "");
```

### 🟠 XSS — `adminer.php:17360` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17360 +17360 @@
+		// FIX: esc_html( $_GET["ns"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo ($_GET["ns"] !== "" ? '<a href="' . h(ME) . 'schema=">' . lang(62) . "</a>\n" : "");
```

### 🟠 XSS — `adminer.php:17377` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17377 +17377 @@
+		// FIX: esc_html( $new_version )   /* or esc_attr / wp_kses_post depending on context */
 		echo " <a href='https://www.adminer.org/#download'" . target_blank() . " id='version'>" . (version_compare(VERSION, $new_version) < 0 ? h($new_version) : "") . "</a>";
```

### 🟠 XSS — `adminer.php:18894` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -18894 +18894 @@
+					// FIX: esc_html( $_GET["ns"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a href="' . h(substr(ME, 0, -1)) . '">' . h($_GET["ns"]) . '</a> » ';
```

### 🟠 XSS — `adminer.php:18968` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -18968 +18968 @@
+// FIX: esc_html( $messages )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div class='message'>" . implode("</div>\n<div class='message'>", $messages) . "</div>" . script("messagesPrint();");
```

### 🟠 XSS — `adminer.php:18990` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -18990 +18990 @@
+// FIX: esc_html( $_GET["username"] )   /* or esc_attr / wp_kses_post depending on context */
 <span><?php echo h($_GET["username"]) . "\n"; ?></span>
```

### 🟠 XSS — `adminer.php:19643` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19643 +19643 @@
+		// FIX: esc_html( $default_class )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<td id='label-default'$default_class>" . lang(44);
```

### 🟠 XSS — `adminer.php:19644` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19644 +19644 @@
+		// FIX: esc_html( $comment_class )   /* or esc_attr / wp_kses_post depending on context */
 		echo (support("comment") ? "<td id='label-comment'$comment_class>" . lang(42) : "");
```

### 🟠 XSS — `adminer.php:19653` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19653 +19653 @@
+		// FIX: esc_html( $display )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<tr" . ($display ? "" : " style='display: none;'") . ">\n";
```

### 🟠 XSS — `adminer.php:19656` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19656 +19656 @@
+			// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input name='fields[$i][field]' value='" . h($field["field"]) . "' data-maxlength='64' autocapitalize='off' aria-labelledby='label-name'" . (isset($_POST["add"][$i-1]) ? " autofocus" : "") . ">";
```

### 🟠 XSS — `adminer.php:19658` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19658 +19658 @@
+		// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 		echo input_hidden("fields[$i][orig]", $orig);
```

### 🟠 XSS — `adminer.php:19663` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19663 +19663 @@
+			// FIX: esc_html( $default_class )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<td$default_class>" . (driver()->generated
```

### 🟠 XSS — `adminer.php:19670` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19670 +19670 @@
+			// FIX: esc_html( $comment_class )   /* or esc_attr / wp_kses_post depending on context */
 			echo (support("comment") ? "<td$comment_class><input name='fields[$i][comment]' value='" . h($field["comment"]) . "' data-maxlength='" . (min_version(5.5) ? 1024 : 255) . "' aria-labelledby='label-comment'>" : "");
```

### 🟠 XSS — `adminer.php:19678` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19678 +19678 @@
+		// FIX: esc_html( $orig )   /* or esc_attr / wp_kses_post depending on context */
 		echo ($orig == "" || support("drop_col") ? icon("cross", "drop_col[$i]", "x", lang(112)) : "");
```

### 🟠 XSS — `adminer.php:19961` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19961 +19961 @@
+				// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<tr>" . (support("database") ? "<td>" . checkbox("db[]", $db, in_array($db, (array) $_POST["db"]), "", "", "", $id) : "");
```

### 🟠 XSS — `adminer.php:20059` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20059 +20059 @@
+// FIX: esc_html( $row[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo driver()->value($row[0], $fields[$_GET["field"]]);
```

### 🟠 XSS — `adminer.php:20124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20124 +20124 @@
+				// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<tr title='" . h($name) . "'>";
```

### 🟠 XSS — `adminer.php:20139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20139 +20139 @@
+				// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<td><a href="' . h(ME . 'foreign=' . urlencode($TABLE) . '&name=' . urlencode($name)) . '">' . lang(139) . '</a>';
```

### 🟠 XSS — `adminer.php:20154` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20154 +20154 @@
+				// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<td><code class='jush-" . JUSH . "'>" . h($val);
```

### 🟠 XSS — `adminer.php:20170` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20170 +20170 @@
+			// FIX: esc_html( $val[0] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<tr valign='top'><td>" . h($val[0]) . "<td>" . h($val[1]) . "<th>" . h($key) . "<td><a href='" . h(ME . 'trigger=' . urlencode($TABLE) . '&name=' . urlencode($key)) . "'>" . lang(139) . "</a>\n";
```

### 🟠 XSS — `adminer.php:20352` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20352 +20352 @@
+					// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 					echo use_sql($db, $style) . ";\n\n";
```

### 🟠 XSS — `adminer.php:20467` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20467 +20467 @@
+// FIX: esc_html( $row["output"] )   /* or esc_attr / wp_kses_post depending on context */
 echo "<tr><th>" . lang(147) . "<td>" . html_radios("output", adminer()->dumpOutput(), $row["output"]) . "\n";
```

### 🟠 XSS — `adminer.php:20469` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20469 +20469 @@
+// FIX: esc_html( $row["format"] )   /* or esc_attr / wp_kses_post depending on context */
 echo "<tr><th>" . lang(148) . "<td>" . html_radios("format", adminer()->dumpFormat(), $row["format"]) . "\n";
```

### 🟠 XSS — `adminer.php:20471` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20471 +20471 @@
+// FIX: esc_html( $db_style )   /* or esc_attr / wp_kses_post depending on context */
 echo (JUSH == "sqlite" ? "" : "<tr><th>" . lang(29) . "<td>" . html_select('db_style', $db_style, $row["db_style"])
```

### 🟠 XSS — `adminer.php:20477` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20477 +20477 @@
+// FIX: esc_html( $table_style )   /* or esc_attr / wp_kses_post depending on context */
 echo "<tr><th>" . lang(124) . "<td>" . html_select('table_style', $table_style, $row["table_style"])
```

### 🟠 XSS — `adminer.php:20482` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20482 +20482 @@
+// FIX: esc_html( $data_style )   /* or esc_attr / wp_kses_post depending on context */
 echo "<tr><th>" . lang(149) . "<td>" . html_select('data_style', $data_style, $row["data_style"]);
```

### 🟠 XSS — `adminer.php:20508` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20508 +20508 @@
+			// FIX: esc_html( $print )   /* or esc_attr / wp_kses_post depending on context */
 			echo "$print<td align='right'><label class='block'><span id='Rows-" . h($name) . "'></span>" . checkbox("data[]", $name, $checked) . "</label>\n";
```

### 🟠 XSS — `adminer.php:20528` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20528 +20528 @@
+				// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<tr><td>" . checkbox("databases[]", $db, $TABLE == "" || $TABLE == "$prefix%", $db, "", "block") . "\n";
```

### 🟠 XSS — `adminer.php:20585` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20585 +20585 @@
+		// FIX: esc_html( $_POST[query] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "$_POST[query]\n";
```

### 🟠 XSS — `adminer.php:20722` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20722 +20722 @@
+									// FIX: esc_html( $_POST["only_errors"] )   /* or esc_attr / wp_kses_post depending on context */
 									echo ($_POST["only_errors"] ? $print : "");
```

### 🟠 XSS — `adminer.php:20748` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20748 +20748 @@
+											// FIX: esc_html( $num_rows )   /* or esc_attr / wp_kses_post depending on context */
 											echo "<p class='sql-footer'>" . ($num_rows ? ($limit && $num_rows > $limit ? lang(153, $limit) : "") . lang(154, $num_rows) : "");
```

### 🟠 XSS — `adminer.php:20754` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20754 +20754 @@
+											// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 											echo ", <a href='#$id'>" . lang(68) . "</a>" . script("qsl('a').onclick = partial(toggle, '$id');", "") . "<span id='$id' class='hidden'>: "
```

### 🟡 XSS — `adminer.php:1408` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1408 +1408 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo "<tr>"
```

### 🟡 XSS — `adminer.php:16826` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16826 +16826 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div>" . select_input(
```

### 🟡 XSS — `adminer.php:17503` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17503 +17503 @@
+// FIX: esc_html( $table )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li><a href="' . h(ME) . 'select=' . urlencode($table) . '"'
```

### 🟡 XSS — `adminer.php:17507` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17507 +17507 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo (support("table") || support("indexes")
```

### 🟡 XSS — `adminer.php:20082` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20082 +20082 @@
+// FIX: esc_html( $comment )   /* or esc_attr / wp_kses_post depending on context */
 echo "<p class='nowrap'>" . lang(42) . ": " . h($comment) . "\n";
```

### 🟡 XSS — `adminer.php:20130` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20130 +20130 @@
+// FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
 echo "<td><a href='" . h($link . "table=" . urlencode($foreign_key["table"])) . "'>"
```

### 🟡 XSS — `adminer.php:20182` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20182 +20182 @@
+// FIX: esc_html( $partition[partition_by] )   /* or esc_attr / wp_kses_post depending on context */
 echo "<p><code class='jush-" . JUSH . "'>BY " . h("$partition[partition_by]($partition[partition])") . "</code>\n";
```

### 🟡 XSS — `adminer.php:20512` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20512 +20512 @@
+// FIX: esc_html( $views )   /* or esc_attr / wp_kses_post depending on context */
 echo $views;
```

### 🟡 XSS — `adminer.php:20700` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20700 +20700 @@
+// FIX: esc_html( $print )   /* or esc_attr / wp_kses_post depending on context */
 echo $print;
```

### 🟡 XSS — `adminer.php:20708` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20708 +20708 @@
+// FIX: esc_html( $print )   /* or esc_attr / wp_kses_post depending on context */
 echo $print;
```

### 🟢 XSS — `adminer.php:17419` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17419 +17419 @@
+// FIX: esc_html( $actions )   /* or esc_attr / wp_kses_post depending on context */
 echo ($actions ? "<p class='links'>\n" . implode("\n", $actions) . "\n" : "");
```

### 🟢 LFI — `index.php:140` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -140 +140 @@
+// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 $body = file_get_contents($conduit['url'], false, stream_context_create([
```

### 🟢 SSRF — `index.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `curl_init`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches curl_init

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -168 +168 @@
+// FIX: wp_http_validate_url( $curl ) + host allowlist before the request
 ($curl = curl_init($conduit['url']))
```

### ⚪ OPEN_REDIRECT — `adminer.php:476` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -476 +476 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 		header("Location: $location");
```

### ⚪ HEADER_INJECTION — `adminer.php:476` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -476 +476 @@
+		// FIX: strip CR/LF and sanitize before header( $location )
 		header("Location: $location");
```

### ⚪ XSS — `adminer.php:1074` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1074 +1074 @@
+	// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<a href='#fieldset-$id'>$legend</a>";
```

### ⚪ XSS — `adminer.php:1075` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1075 +1075 @@
+	// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 	echo script("qsl('a').onclick = partial(toggle, 'fieldset-$id');", "");
```

### ⚪ XSS — `adminer.php:1077` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1077 +1077 @@
+	// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<div id='fieldset-$id'" . ($visible ? "" : " class='hidden'") . ">\n";
```

### ⚪ XSS — `adminer.php:1110` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1110 +1110 @@
+				// FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
 				echo input_hidden(($prefix ? $prefix . "[$key]" : $key), $val);
```

### ⚪ XSS — `adminer.php:1202` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1202 +1202 @@
+			// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input type='file' name='fields-$name'>";
```

### ⚪ XSS — `adminer.php:1310` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1310 +1310 @@
+				// FIX: esc_html( $sep )   /* or esc_attr / wp_kses_post depending on context */
 				echo "$sep<li>" . ($result ? $print : "<p class='error'>$print: " . error()) . "\n";
```

### ⚪ XSS — `adminer.php:1422` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1422 +1422 @@
+			// FIX: esc_html( $update )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input type='submit' name='insert' value='" . ($update
```

### ⚪ XSS — `adminer.php:1426` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1426 +1426 @@
+			// FIX: esc_html( $update )   /* or esc_attr / wp_kses_post depending on context */
 			echo ($update ? script("qsl('input').onclick = function () { return !ajaxForm(this.form, '" . lang(19) . "…', this); };") : "");
```

### ⚪ XSS — `adminer.php:1429` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1429 +1429 @@
+	// FIX: esc_html( $update )   /* or esc_attr / wp_kses_post depending on context */
 	echo ($update ? "<input type='submit' name='delete' value='" . lang(20) . "'>" . confirm() . "\n" : "");
```

### ⚪ XSS — `adminer.php:16198` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16198 +16198 @@
+			// FIX: esc_html( $query )   /* or esc_attr / wp_kses_post depending on context */
 			echo adminer()->selectQuery($query, $start, !$return);
```

### ⚪ LFI — `adminer.php:16519` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16519 +16519 @@
+				// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 				$file = file_get_contents($filename);
```

### ⚪ XSS — `adminer.php:16609` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16609 +16609 @@
+		// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 		echo doc_link(array(JUSH => driver()->tableHelp($name, $is_view)), "?");
```

### ⚪ XSS — `adminer.php:16742` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16742 +16742 @@
+			// FIX: esc_html( $field["default"] )   /* or esc_attr / wp_kses_post depending on context */
 			echo (isset($field["default"]) ? " <span title='" . lang(44) . "'>[<b>" . ($field["generated"] ? "<code class='jush-" . JUSH . "'>$default</code>" : $default) . "</b>]</span>" : "");
```

### ⚪ XSS — `adminer.php:16771` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16771 +16771 @@
+			// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<tr title='" . h($name) . "'>";
```

### ⚪ XSS — `adminer.php:17397` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17397 +17397 @@
+				// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<ul id='logins'>\n$output</ul>\n" . script("mixin(qs('#logins'), {onmouseover: menuOver, onmouseout: menuOut});");
```

### ⚪ XSS — `adminer.php:17453` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17453 +17453 @@
+					// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 					echo "jushLinks.$val = jushLinks." . JUSH . ";\n";
```

### ⚪ XSS — `adminer.php:17479` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17479 +17479 @@
+		// FIX: esc_html( $databases )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<label title='" . lang(29) . "'>" . lang(70) . ": " . ($databases
```

### ⚪ XSS — `adminer.php:17483` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17483 +17483 @@
+		// FIX: esc_html( $databases )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input type='submit' value='" . lang(22) . "'" . ($databases ? " class='hidden'" : "") . ">\n";
```

### ⚪ XSS — `adminer.php:17487` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17487 +17487 @@
+				// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 				echo input_hidden($val);
```

### ⚪ RCE — `adminer.php:17626` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17626 +17626 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 			$value = call_user_func_array(array($plugin, $name), $args);
```

### ⚪ SQLI — `adminer.php:17771` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `mysqli_query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17771 +17771 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = @($unbuffered ? mysql_unbuffered_query($query, $this->link) : mysql_query($query, $this->link)); // @ - mute mysql.trace_mode
```

### ⚪ XSS — `adminer.php:17998` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -17998 +17998 @@
+				// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 				print_select_result($result); // print_select_result() usually needs to print a big table progressively
```

### ⚪ XSS — `adminer.php:19399` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19399 +19399 @@
+				// FIX: esc_html( $orgtable )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<th" . ($orgtable != "" || $field->name != $orgname ? " title='" . h(($orgtable != "" ? "$orgtable." : "") . $orgname) . "'" : "") . ">" . h($name)
```

### ⚪ XSS — `adminer.php:19431` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19431 +19431 @@
+			// FIX: esc_html( $types[$key] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<td" . ($types[$key] <= 9 || $types[$key] == 246 ? " class='number'" : "") . ">$val";
```

### ⚪ XSS — `adminer.php:19463` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19463 +19463 @@
+	// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<textarea name='" . h($name) . "' rows='$rows' cols='$cols' class='sqlarea jush-" . JUSH . "' spellcheck='false' wrap='off'>";
```

### ⚪ XSS — `adminer.php:19466` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19466 +19466 @@
+			// FIX: esc_html( $val[0] )   /* or esc_attr / wp_kses_post depending on context */
 			echo h($val[0]) . "\n\n\n"; // $val == array($query, $time, $elapsed)
```

### ⚪ XSS — `adminer.php:19469` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19469 +19469 @@
+		// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 		echo h($value);
```

### ⚪ XSS — `adminer.php:19495` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19495 +19495 @@
+		// FIX: esc_html( $first )   /* or esc_attr / wp_kses_post depending on context */
 		echo ($first ? "" : ",") . "\n\t\"" . addcslashes($key, "\r\n\t\"\\/") . '": ' . ($val !== null ? ($escape ? '"' . addcslashes($val, "\r\n\"\\/") . '"' : $val) : 'null');
```

### ⚪ XSS — `adminer.php:19519` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19519 +19519 @@
+	// FIX: esc_html( $extra_types )   /* or esc_attr / wp_kses_post depending on context */
 	echo optionlist(array_merge($extra_types, $structured_types), $type);
```

### ⚪ XSS — `adminer.php:19529` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19529 +19529 @@
+	// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 	echo (driver()->unsigned ? "<select name='" . h($key) . "[unsigned]'" . (!$type || preg_match(number_type(), $type) ? "" : " class='hidden'") . '><option>' . optionlist(driver()->unsigned, $field["unsigned"]) . '</select>' : '');
```

### ⚪ XSS — `adminer.php:19530` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19530 +19530 @@
+	// FIX: esc_html( $field['on_update'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo (isset($field['on_update']) ? "<select name='" . h($key) . "[on_update]'" . (preg_match('~timestamp|datetime~', $type) ? "" : " class='hidden'") . '>'
```

### ⚪ XSS — `adminer.php:19628` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19628 +19628 @@
+	// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 	echo ($type == "PROCEDURE" ? "<td>" : "");
```

### ⚪ XSS — `adminer.php:19629` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19629 +19629 @@
+	// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<th id='label-name'>" . ($type == "TABLE" ? lang(105) : lang(106));
```

### ⚪ XSS — `adminer.php:19654` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19654 +19654 @@
+		// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 		echo ($type == "PROCEDURE" ? "<td>" . html_select("fields[$i][inout]", explode("|", driver()->inout), $field["inout"]) : "") . "<th>";
```

### ⚪ XSS — `adminer.php:19669` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19669 +19669 @@
+			// FIX: esc_html( $field["default"] )   /* or esc_attr / wp_kses_post depending on context */
 			echo (preg_match('~\n~', $field["default"]) ? "<textarea$attrs rows='2' cols='30' style='vertical-align: bottom;'>\n$value</textarea>" : "<input$attrs value='$value'>"); // \n to preserve the leading newline
```

### ⚪ XSS — `adminer.php:19846` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19846 +19846 @@
+	// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 	echo $return;
```

### ⚪ XSS — `adminer.php:19847` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19847 +19847 @@
+	// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 	echo str_repeat("\0", 512 - strlen($return));
```

### ⚪ XSS — `adminer.php:19935` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19935 +19935 @@
+				// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<a href='" . h(ME) . "$key='>$val</a>\n";
```

### ⚪ XSS — `adminer.php:19962` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19962 +19962 @@
+				// FIX: esc_html( $root )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<th><a href='$root' id='$id'>" . h($db) . "</a>";
```

### ⚪ XSS — `adminer.php:19965` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19965 +19965 @@
+				// FIX: esc_html( $root )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<td align='right'><a href='$root&amp;schema=' id='tables-" . h($db) . "' title='" . lang(62) . "'>" . ($_GET["dbsize"] ? $tables : "?") . "</a>";
```

### ⚪ XSS — `adminer.php:19966` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -19966 +19966 @@
+				// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<td align='right' id='size-" . h($db) . "'>" . ($_GET["dbsize"] ? db_size($db) : "?");
```

### ⚪ HEADER_INJECTION — `adminer.php:20055` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20055 +20055 @@
+// FIX: strip CR/LF and sanitize before header( $TABLE )
 header("Content-Disposition: attachment; filename=" . friendly_url("$TABLE-" . implode("_", $_GET["where"])) . "." . friendly_url($_GET["field"]));
```

### ⚪ XSS — `adminer.php:20258` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20258 +20258 @@
+		// FIX: esc_html( $field["primary"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<br>" . ($field["primary"] ? "<i>$val</i>" : $val);
```

### ⚪ XSS — `adminer.php:20426` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20426 +20426 @@
+							// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 							echo foreign_keys_sql($name);
```

### ⚪ XSS — `adminer.php:20520` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20520 +20520 @@
+	// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<label class='block'><input type='checkbox' id='check-databases'" . ($TABLE == "" ? " checked" : "") . ">" . lang(29) . "</label>";
```

### ⚪ XSS — `adminer.php:20773` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20773 +20773 @@
+									// FIX: esc_html( $warnings )   /* or esc_attr / wp_kses_post depending on context */
 									echo ($warnings ? "<div id='$warnings_id' class='hidden'>\n$warnings</div>\n" : "");
```

### ⚪ XSS — `adminer.php:20804` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20804 +20804 @@
+		// FIX: esc_html( $query )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<p class='error'>" . upload_error($query) . "\n";
```

### ⚪ XSS — `adminer.php:20823` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20823 +20823 @@
+	// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 	echo script(($_POST ? "" : "qs('textarea').focus();\n") . "qs('#form').onsubmit = partial(sqlSubmit, qs('#form'), '" . js_escape(remove_from_uri("sql|limit|error_stops|only_errors|history")) . "');");
```

### ⚪ XSS — `adminer.php:20827` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20827 +20827 @@
+	// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 	echo lang(159) . ": <input type='number' name='limit' class='size' value='" . h($_POST ? $_POST["limit"] : $_GET["limit"]) . "'>\n";
```

### ⚪ XSS — `adminer.php:20844` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20844 +20844 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 echo checkbox("error_stops", 1, ($_POST ? $_POST["error_stops"] : isset($_GET["import"]) || $_GET["error_stops"]), lang(164)) . "\n";
```

### ⚪ XSS — `adminer.php:20845` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20845 +20845 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 echo checkbox("only_errors", 1, ($_POST ? $_POST["only_errors"] : isset($_GET["import"]) || $_GET["only_errors"]), lang(165)) . "\n";
```

### ⚪ XSS — `adminer.php:21155` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21155 +21155 @@
+	// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 	echo lang(175) . ": <input name='name'" . ($TABLE == "" && !$_POST ? " autofocus" : "") . " data-maxlength='64' value='" . h($row["name"]) . "' autocapitalize='off'>\n";
```

### ⚪ XSS — `adminer.php:21156` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21156 +21156 @@
+	// FIX: esc_html( $engines )   /* or esc_attr / wp_kses_post depending on context */
 	echo ($engines ? html_select("Engine", array("" => "(" . lang(176) . ")") + $engines, $row["Engine"]) . on_help("event.target.value", 1) . script("qsl('select').onchange = helpClose;") . "\n" : "");
```

### ⚪ XSS — `adminer.php:21159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21159 +21159 @@
+		// FIX: esc_html( $row["Collation"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo (preg_match("~sqlite|mssql~", JUSH) ? "" : "<input list='collations' name='Collation' value='" . h($row["Collation"]) . "' placeholder='(" . lang(102) . ")'>\n");
```

### ⚪ XSS — `adminer.php:21171` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21171 +21171 @@
+	// FIX: esc_html( $row["Auto_increment"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo lang(43) . ": <input type='number' name='Auto_increment' class='size' value='" . h($row["Auto_increment"]) . "'>\n";
```

### ⚪ XSS — `adminer.php:21172` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21172 +21172 @@
+	// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 	echo checkbox("defaults", 1, ($_POST ? $_POST["defaults"] : get_setting("defaults")), lang(177), "columnShow(this.checked, 5)", "jsonly");
```

### ⚪ XSS — `adminer.php:21188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21188 +21188 @@
-<input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, $TABLE));  } 
+// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
+<input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, $TABLE));  }
```

### ⚪ XSS — `adminer.php:21192` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21192 +21192 @@
+	// FIX: esc_html( $partition_by )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<p>" . html_select("partition_by", array_merge(array(""), $partition_by), $row["partition_by"]) . on_help("event.target.value.replace(/./, 'PARTITION BY \$&')", 1) . script("qsl('select').onchange = partitionByChange;");
```

### ⚪ XSS — `adminer.php:21193` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21193 +21193 @@
+	// FIX: esc_html( $row["partition"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo "(<input name='partition' value='" . h($row["partition"]) . "'>)\n";
```

### ⚪ XSS — `adminer.php:21194` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21194 +21194 @@
+	// FIX: esc_html( $partition_table )   /* or esc_attr / wp_kses_post depending on context */
 	echo lang(180) . ": <input type='number' name='partitions' class='size" . ($partition_table || !$row["partition_by"] ? " hidden" : "") . "' value='" . h($row["partitions"]) . "'>\n";
```

### ⚪ XSS — `adminer.php:21199` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21199 +21199 @@
+		// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<td><input name="partition_names[]" value="' . h($val) . '" autocapitalize="off">';
```

### ⚪ XSS — `adminer.php:21200` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21200 +21200 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo ($key == count($row["partition_names"]) - 1 ? script("qsl('input').oninput = partitionNameChange;") : '');
```

### ⚪ XSS — `adminer.php:21201` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21201 +21201 @@
+		// FIX: esc_html( $row["partition_values"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<td><input name="partition_values[]" value="' . h(idx($row["partition_values"], $key)) . '">';
```

### ⚪ XSS — `adminer.php:21333` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21333 +21333 @@
+	// FIX: esc_html( $show_options )   /* or esc_attr / wp_kses_post depending on context */
 	echo checkbox("options", 1, $show_options, lang(108), "indexOptionsShow(this.checked)", "jsonly") . "\n";
```

### ⚪ XSS — `adminer.php:21355` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21355 +21355 @@
+		// FIX: esc_html( $j )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<tr><td>" . html_select("indexes[$j][type]", array(-1 => "") + $index_types, $index["type"], ($j == count($row["indexes"]) ? "indexesAddRow.call(this);" : ""), "label-type");
```

### ⚪ XSS — `adminer.php:21455` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21455 +21455 @@
+// FIX: esc_html( $_POST["add"] )   /* or esc_attr / wp_kses_post depending on context */
 echo ($_POST["add"] || strpos($name, "\n")
```

### ⚪ XSS — `adminer.php:21516` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21516 +21516 @@
+	// FIX: esc_html( $query )   /* or esc_attr / wp_kses_post depending on context */
 	echo adminer()->selectQuery($query, $start, !$result);
```

### ⚪ XSS — `adminer.php:21663` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21663 +21663 @@
+// FIX: esc_html( $referencable )   /* or esc_attr / wp_kses_post depending on context */
 echo "<p><label>" . lang(201) . ": " . html_select("table", $referencable, $row["table"], $onchange) . "</label>\n";
```

### ⚪ XSS — `adminer.php:21671` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21671 +21671 @@
+	// FIX: esc_html( $dbs )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<label>" . lang(70) . ": " . html_select("db", $dbs, $row["db"] != "" ? $row["db"] : $_GET["db"], $onchange) . "</label>";
```

### ⚪ XSS — `adminer.php:21682` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21682 +21682 @@
+	// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<td>" . html_select("source[" . (+$key) . "]", array(-1 => "") + $source, $val, ($j == count($row["source"]) - 1 ? "foreignAddRow.call(this);" : ""), "label-source");
```

### ⚪ XSS — `adminer.php:21683` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21683 +21683 @@
+	// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<td>" . html_select("target[" . (+$key) . "]", $target, idx($row["target"], $key), "", "label-target");
```

### ⚪ XSS — `adminer.php:21689` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21689 +21689 @@
+// FIX: esc_html( $row["on_delete"] )   /* or esc_attr / wp_kses_post depending on context */
 <label><?php echo lang(104); ?>: <?php echo html_select("on_delete", array(-1 => "") + explode("|", driver()->onActions), $row["on_delete"]); ?></label>
```

### ⚪ XSS — `adminer.php:21690` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21690 +21690 @@
+// FIX: esc_html( $row["on_update"] )   /* or esc_attr / wp_kses_post depending on context */
 <label><?php echo lang(103); ?>: <?php echo html_select("on_update", array(-1 => "") + explode("|", driver()->onActions), $row["on_update"]); ?></label>
```

### ⚪ XSS — `adminer.php:21691` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21691 +21691 @@
+// FIX: esc_html( $row["deferrable"] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo (DRIVER === 'pgsql' ? html_select("deferrable", array('NOT DEFERRABLE', 'DEFERRABLE', 'DEFERRABLE INITIALLY DEFERRED'), $row["deferrable"]) . ' ' : '');  echo doc_link(array(
```

### ⚪ XSS — `adminer.php:21702` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21702 +21702 @@
+// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, $name));  }  echo input_token(); ?>
```

### ⚪ XSS — `adminer.php:21756` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21756 +21756 @@
+// FIX: esc_html( $row["name"] )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo lang(188); ?>: <input name="name" value="<?php echo h($row["name"]); ?>" data-maxlength="64" autocapitalize="off">
```

### ⚪ XSS — `adminer.php:21757` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21757 +21757 @@
+// FIX: esc_html( $row["materialized"] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo (support("materializedview") ? " " . checkbox("materialized", 1, $row["materialized"], lang(131)) : ""); ?>
```

### ⚪ XSS — `adminer.php:21762` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21762 +21762 @@
+// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, $TABLE));  }  echo input_token(); ?>
```

### ⚪ XSS — `adminer.php:21808` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21808 +21808 @@
+// FIX: esc_html( $row["EVENT_NAME"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(188); ?><td><input name="EVENT_NAME" value="<?php echo h($row["EVENT_NAME"]); ?>" data-maxlength="64" autocapitalize="off">
```

### ⚪ XSS — `adminer.php:21809` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21809 +21809 @@
+// FIX: esc_html( $row[EXECUTE_AT] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th title="datetime"><?php echo lang(213); ?><td><input name="STARTS" value="<?php echo h("$row[EXECUTE_AT]$row[STARTS]"); ?>">
```

### ⚪ XSS — `adminer.php:21810` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21810 +21810 @@
+// FIX: esc_html( $row["ENDS"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th title="datetime"><?php echo lang(214); ?><td><input name="ENDS" value="<?php echo h($row["ENDS"]); ?>">
```

### ⚪ XSS — `adminer.php:21811` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21811 +21811 @@
+// FIX: esc_html( $row["INTERVAL_VALUE"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(215); ?><td><input type="number" name="INTERVAL_VALUE" value="<?php echo h($row["INTERVAL_VALUE"]); ?>" class="size"> <?php echo html_select("INTERVAL_FIELD", $intervals, $row["INTERVAL_FIELD"]); ?>
```

### ⚪ XSS — `adminer.php:21812` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21812 +21812 @@
+// FIX: esc_html( $statuses )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(119); ?><td><?php echo html_select("STATUS", $statuses, $row["STATUS"]); ?>
```

### ⚪ XSS — `adminer.php:21813` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21813 +21813 @@
+// FIX: esc_html( $row["EVENT_COMMENT"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(42); ?><td><input name="EVENT_COMMENT" value="<?php echo h($row["EVENT_COMMENT"]); ?>" data-maxlength="64">
```

### ⚪ XSS — `adminer.php:21814` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21814 +21814 @@
+// FIX: esc_html( $row["ON_COMPLETION"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><td><?php echo checkbox("ON_COMPLETION", "PRESERVE", $row["ON_COMPLETION"] == "PRESERVE", lang(216)); ?>
```

### ⚪ XSS — `adminer.php:21820` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21820 +21820 @@
+// FIX: esc_html( $EVENT )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, $EVENT));  }  echo input_token(); ?>
```

### ⚪ XSS — `adminer.php:21871` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21871 +21871 @@
+// FIX: esc_html( $row["name"] )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo lang(188); ?>: <input name="name" value="<?php echo h($row["name"]); ?>" data-maxlength="64" autocapitalize="off">
```

### ⚪ XSS — `adminer.php:21872` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21872 +21872 @@
+// FIX: esc_html( $routine_languages )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo ($routine_languages ? "<label>" . lang(21) . ": " . html_select("language", $routine_languages, $row["language"]) . "</label>\n" : ""); ?>
```

### ⚪ XSS — `adminer.php:21890` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21890 +21890 @@
+// FIX: esc_html( $PROCEDURE )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, $PROCEDURE));  }  echo input_token(); ?>
```

### ⚪ XSS — `adminer.php:21926` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21926 +21926 @@
+	// FIX: esc_html( $row["name"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo lang(188) . ': <input name="name" value="' . h($row["name"]) . '" data-maxlength="64" autocapitalize="off"> ';
```

### ⚪ XSS — `adminer.php:21939` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21939 +21939 @@
+// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, $name));  }  echo input_token(); ?>
```

### ⚪ XSS — `adminer.php:21979` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21979 +21979 @@
+// FIX: esc_html( $trigger_options["Timing"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(234); ?><td><?php echo html_select("Timing", $trigger_options["Timing"], $row["Timing"], "triggerChange(/^" . preg_quote($TABLE, "/") . "_[ba][iud]$/, '" . js_escape($TABLE) . "', this.form);"); ?>
```

### ⚪ XSS — `adminer.php:21980` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21980 +21980 @@
+// FIX: esc_html( $trigger_options["Event"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(235); ?><td><?php echo html_select("Event", $trigger_options["Event"], $row["Event"], "this.form['Timing'].onchange();");  echo (in_array("UPDATE OF", $trigger_options["Event"]) ? " <input name='Of' value='" . h($row["Of"]) . "' class='hidden'>": ""); ?>
```

### ⚪ XSS — `adminer.php:21981` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21981 +21981 @@
+// FIX: esc_html( $trigger_options["Type"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(41); ?><td><?php echo html_select("Type", $trigger_options["Type"], $row["Type"]); ?>
```

### ⚪ XSS — `adminer.php:21983` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21983 +21983 @@
+// FIX: esc_html( $row["Trigger"] )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo lang(188); ?>: <input name="Trigger" value="<?php echo h($row["Trigger"]); ?>" data-maxlength="64" autocapitalize="off">
```

### ⚪ XSS — `adminer.php:21989` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -21989 +21989 @@
+// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, $name));  }  echo input_token(); ?>
```

### ⚪ XSS — `adminer.php:22128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22128 +22128 @@
+// FIX: esc_html( $row["host"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(25); ?><td><input name="host" data-maxlength="60" value="<?php echo h($row["host"]); ?>" autocapitalize="off">
```

### ⚪ XSS — `adminer.php:22129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22129 +22129 @@
+// FIX: esc_html( $row["user"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(27); ?><td><input name="user" data-maxlength="80" value="<?php echo h($row["user"]); ?>" autocapitalize="off">
```

### ⚪ XSS — `adminer.php:22130` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22130 +22130 @@
+// FIX: esc_html( $row["pass"] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?php echo lang(28); ?><td><input name="pass" id="pass" value="<?php echo h($row["pass"]); ?>" autocomplete="new-password">
```

### ⚪ XSS — `adminer.php:22131` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22131 +22131 @@
+// FIX: esc_html( $row["hashed"] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo ($row["hashed"] ? "" : script("typePassword(qs('#pass'));"));  echo (min_version(8) ? "" : checkbox("hashed", 1, $row["hashed"], lang(239), "typePassword(this.form['pass'], this.checked);")); ?>
```

### ⚪ XSS — `adminer.php:22167` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22167 +22167 @@
+				// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<td><select name=$name><option><option value='1'" . ($value ? " selected" : "") . ">" . lang(241) . "<option value='0'" . ($value == "0" ? " selected" : "") . ">" . lang(242) . "</select>";
```

### ⚪ XSS — `adminer.php:22170` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22170 +22170 @@
+				// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<input type='checkbox' name=$name value='1'" . ($value ? " checked" : "") . ($privilege == "All privileges"
```

### ⚪ XSS — `adminer.php:22185` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22185 +22185 @@
+// FIX: esc_html( $USER )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="drop" value="<?php echo lang(128); ?>"><?php echo confirm(lang(178, "$USER@$_GET[host]"));  }  echo input_token(); ?>
```

### ⚪ XSS — `adminer.php:22224` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22224 +22224 @@
+	// FIX: esc_html( $row[JUSH == "sql" ? "Id" : "pid"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<tr>" . (support("kill") ? "<td>" . checkbox("kill[]", $row[JUSH == "sql" ? "Id" : "pid"], 0) : "");
```

### ⚪ XSS — `adminer.php:22298` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22298 +22298 @@
+			// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 			echo first($return->fetch_row());
```

### ⚪ XSS — `adminer.php:22509` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22509 +22509 @@
+	// FIX: esc_html( $_GET["ns"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo (DB != "" ? input_hidden("db", DB) . (isset($_GET["ns"]) ? input_hidden("ns", $_GET["ns"]) : "") : ""); // not used in Editor
```

### ⚪ XSS — `adminer.php:22510` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22510 +22510 @@
+	// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 	echo input_hidden("select", $TABLE);
```

### ⚪ XSS — `adminer.php:22581` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22581 +22581 @@
+			// FIX: esc_html( $group )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<thead><tr>" . (!$group && $select
```

### ⚪ XSS — `adminer.php:22654` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22654 +22654 @@
+				// FIX: esc_html( $group )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<tr>" . (!$group && $select ? "" : "<td>"
```

### ⚪ XSS — `adminer.php:22709` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22709 +22709 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						echo "<td id='$id'" . ($is_number && ($val === null || is_numeric(strip_tags($html)) || $type == "money") ? " class='number'" : "");
```

### ⚪ XSS — `adminer.php:22712` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22712 +22712 @@
+							// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 							echo ">" . ($text ? "<textarea name='$id' cols='30' rows='" . (substr_count($row[$key], "\n") + 1) . "'>$h_value</textarea>" : "<input name='$id' value='$h_value' size='$lengths[$key]'>");
```

### ⚪ XSS — `adminer.php:22757` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22757 +22757 @@
+					// FIX: esc_html( $found_rows )   /* or esc_attr / wp_kses_post depending on context */
 					echo (($found_rows === false ? count($rows) + 1 : $found_rows - $page * $limit) > $limit
```

### ⚪ XSS — `adminer.php:22775` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22775 +22775 @@
+						// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 						echo script("qsl('a').onclick = function () { pageClick(this.href, +prompt('" . lang(258) . "', '" . ($page + 1) . "')); return false; };");
```

### ⚪ XSS — `adminer.php:22776` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22776 +22776 @@
+						// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 						echo pagination(0, $page) . ($page > 5 ? " …" : "");
```

### ⚪ XSS — `adminer.php:22778` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22778 +22778 @@
+							// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 							echo pagination($i, $page);
```

### ⚪ XSS — `adminer.php:22781` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22781 +22781 @@
+							// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 							echo ($page + 5 < $max_page ? " …" : "");
```

### ⚪ XSS — `adminer.php:22789` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22789 +22789 @@
+						// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 						echo pagination(0, $page) . ($page > 1 ? " …" : "");
```

### ⚪ XSS — `adminer.php:22790` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22790 +22790 @@
+						// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 						echo ($page ? pagination($page, $page) : "");
```

### ⚪ XSS — `adminer.php:22791` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22791 +22791 @@
+						// FIX: esc_html( $max_page )   /* or esc_attr / wp_kses_post depending on context */
 						echo ($max_page > $page ? pagination($page + 1, $page) . ($max_page > $page + 1 ? " …" : "") : "");
```

### ⚪ XSS — `adminer.php:22805` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22805 +22805 @@
+// FIX: esc_html( $_GET["modify"] )   /* or esc_attr / wp_kses_post depending on context */
 <fieldset<?php echo ($_GET["modify"] ? '' : ' class="jsonly"'); ?>><legend><?php echo lang(252); ?></legend><div>
```

### ⚪ XSS — `adminer.php:22806` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22806 +22806 @@
+// FIX: esc_html( $_GET["modify"] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" value="<?php echo lang(16); ?>"<?php echo ($_GET["modify"] ? '' : ' title="' . lang(248) . '"'); ?>>
```

### ⚪ XSS — `adminer.php:22826` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22826 +22826 @@
+					// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 					echo ($output ? html_select("output", $output, $adminer_import["output"]) . " " : "");
```

### ⚪ XSS — `adminer.php:22840` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22840 +22840 @@
+				// FIX: esc_html( $_POST["import"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<span id='import'" . ($_POST["import"] ? "" : " class='hidden'") . ">: ";
```

### ⚪ XSS — `adminer.php:22850` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22850 +22850 @@
+			// FIX: esc_html( $group )   /* or esc_attr / wp_kses_post depending on context */
 			echo (!$group && $select ? "" : script("tableCheck();"));
```

### ⚪ XSS — `adminer.php:22873` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22873 +22873 @@
+		// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<th><code class='jush-" . JUSH . ($status ? "status" : "set") . "'>" . h($key) . "</code>";
```

### ⚪ XSS — `adminer.php:22875` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22875 +22875 @@
+			// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<td>" . nl_br(h($val));
```

### ⚪ XSS — `adminer.php:22995` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22995 +22995 @@
+				// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 				echo html_select("op", adminer()->operators(), idx($_POST, "op", JUSH == "elastic" ? "should" : "LIKE %%"));
```

### ⚪ XSS — `adminer.php:22996` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -22996 +22996 @@
+				// FIX: esc_html( $_POST["query"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo " <input type='search' name='query' value='" . h($_POST["query"]) . "'>";
```

### ⚪ XSS — `adminer.php:23038` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23038 +23038 @@
+				// FIX: esc_html( $view )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<tr><td>' . checkbox(($view ? "views[]" : "tables[]"), $name, in_array("$name", $tables_views, true), "", "", "", $id); // "$name" to check numeric table names
```

### ⚪ XSS — `adminer.php:23087` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23087 +23087 @@
+					// FIX: esc_html( $databases )   /* or esc_attr / wp_kses_post depending on context */
 					echo ($databases ? html_select("target", $databases, $db) : '<input name="target" value="' . h($db) . '" autocapitalize="off">');
```

### ⚪ XSS — `adminer.php:23089` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23089 +23089 @@
+					// FIX: esc_html( $_POST["overwrite"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo (support("copy") ? " <input type='submit' name='copy' value='" . lang(282) . "'> " . checkbox("overwrite", 1, $_POST["overwrite"], lang(283)) : "");
```

### ⚪ XSS — `adminer.php:23118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23118 +23118 @@
+					// FIX: esc_html( $row["ROUTINE_TYPE"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<td>' . h($row["ROUTINE_TYPE"]);
```

### ⚪ XSS — `adminer.php:23119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23119 +23119 @@
+					// FIX: esc_html( $row["DTD_IDENTIFIER"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<td>' . h($row["DTD_IDENTIFIER"]);
```

### ⚪ XSS — `adminer.php:23142` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23142 +23142 @@
+					// FIX: esc_html( $row["Name"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<th>" . h($row["Name"]);
```

### ⚪ XSS — `adminer.php:23143` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23143 +23143 @@
+					// FIX: esc_html( $row["Execute at"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<td>" . ($row["Execute at"] ? lang(285) . "<td>" . $row["Execute at"] : lang(215) . " " . $row["Interval value"] . " " . $row["Interval field"] . "<td>$row[Starts]");
```

### ⚪ XSS — `adminer.php:23144` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23144 +23144 @@
+					// FIX: esc_html( $row[Ends] )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<td>$row[Ends]";
```

## Cross-verified false positives

### ⚫ XSS — `adminer.php:1187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $autofocus/$function)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1187 +1187 @@
+		// FIX: esc_html( $functions )   /* or esc_attr / wp_kses_post depending on context */
 		echo (count($functions) > 1
```

### ⚫ RCE — `adminer.php:1479` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1479 +1479 @@
+	// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $key ) + allowlist
 	echo "/** JUSH - JavaScript Syntax Highlighter\n* @link https://jush.sourceforge.io/\n* @author Jakub Vrana, https://www.vrana.cz\n* @copyright 2007 Jakub Vrana\n* @license https://www.apache.org/licenses/LICENSE-2.0 Apache License, Version 2.0\n*/\n\n/* Limitations:\n<style> and <script> supposes CDATA or HTML comments\nunnecessary escaping (e.g. echo \"\\'\" or ='&quot;') is removed\n*/\n\nvar jush = {\n\tcreate_links: true, // string for extra <a> parameters, e.g. 'target=\"_blank\"'\n\ttimeout: 1000, // milliseconds\n\tcustom_links: { }, // { state: { url: regexp } }, for example { php : { 'doc/\$&.html': /\\b(getData|setData)\\b/g } }\n\tapi: { }, // { state: { function: description } }, for example { php: { array: 'Create an array' } }\n\n\tphp: /<\\?(?!xml)(?:php)?|<script\\s+language\\s*=\\s*(?:\"php\"|'php'|php)\\s*>/i, // asp_tags=0, short_open_tag=1\n\tnum: /(?:0x[0-9a-f]+)|(?:\\b[0-9]+\\.?[0-9]*|\\.[0-9]+)(?:e[+-]?[0-9]+)?/i,\n\n\tregexps: undefined,\n\tsubpatterns: { },\n\n\t/** Link stylesheet\n\t* @param string\n\t* @param [string]\n\t*/\n\tstyle: function (href, media) {\n\t\tvar link = document.createElement('link');\n\t\tlink.rel = 'stylesheet';\n\t\tif (media) {\n\t\t\tlink.media = media;\n\t\t}\n\t\tlink.href = href;\n\t\tdocument.getElementsByTagName('head')[0].appendChild(link);\n\t},\n\n\t/** Highlight text\n\t* @param string\n\t* @param string\n\t* @return string\n\t*/\n\thighlight: function (language, text) {\n\t\tthis.last_tag = '';\n\t\tthis.last_class = '';\n\t\treturn '<span class=\"jush\">' + this.highlight_states([ language ], text.replace(/\\r\\n?/g, '\\n'), !/^(htm|tag|xml|txt)\$/.test(language))[0] + '</span>';\n\t},\n\n\t/** Highlight html\n\t* @param string\n\t* @param string\n\t* @return string\n\t*/\n\thighlight_html: function (language, html) {\n\t\tvar original = html.replace(/<br(\\s+[^>]*)?>/gi, '\\n');\n\t\tvar highlighted = jush.highlight(language, jush.html_entity_decode(original.replace(/<[^>]*>/g, '')));\n\n\t\tvar inject = { };\n\t\tvar pos = 0;\n\t\tvar last_offset = 0;\n\t\toriginal.replace(/(&[^;]+;)|(?:<[^>]+>)+/g, function (str, entity, offset) {\n\t\t\tpos += (offset - last_offset) + (entity ? 1 : 0);\n\t\t\tif (!entity) {\n\t\t\t\tinject[pos] = str;\n\t\t\t}\n\t\t\tlast_offset = offset + str.length;\n\t\t});\n\n\t\tpos = 0;\n\t\thighlighted = highlighted.replace(/([^&<]*)(?:(&[^;]+;)|(?:<[^>]+>)+|\$)/g, function (str, text, entity) {\n\t\t\tfor (var i = text.length; i >= 0; i--) {\n\t\t\t\tif (inject[pos + i]) {\n\t\t\t\t\tstr = str.substr(0, i) + inject[pos + i] + str.substr(i);\n\t\t\t\t\tdelete inject[pos + i];\n\t\t\t\t}\n\t\t\t}\n\t\t\tpos += text.length + (entity ? 1 : 0);\n\t\t\treturn str;\n\t\t});\n\t\treturn highlighted;\n\t},\n\n\t/** Highlight text in tags\n\t* @param mixed tag name or array of HTMLElement\n\t* @param number number of spaces for tab, 0 for tab itself, defaults to 4\n\t*/\n\thighlight_tag: function (tag, tab_width) {\n\t\tvar pre = (typeof tag == 'string' ? document.getElementsByTagName(tag) : tag);\n\t\tvar tab = '';\n\t\tfor (var i = (tab_width !== undefined ? tab_width : 4); i--; ) {\n\t\t\ttab += ' ';\n\t\t}\n\t\tvar i = 0;\n\t\tvar highlight = function () {\n\t\t\tvar start = new Date();\n\t\t\twhile (i < pre.length) {\n\t\t\t\tvar match = /(^|\\s)(?:jush|language(?=-\\S))(\$|\\s|-(\\S+))/.exec(pre[i].className); // https://www.w3.org/TR/html5/text-level-semantics.html#the-code-element\n\t\t\t\tif (match) {\n\t\t\t\t\tvar language = match[3] ? match[3] : 'htm';\n\t\t\t\t\tpre[i].innerHTML = '<span class=\"jush\"><span class=\"jush-' + language + '\">' + jush.highlight_html(language, pre[i].innerHTML.replace(/\\t/g, tab.length ? tab : '\\t')) + '</span></span>'; // span - enable style for class=\"language-\"\n\t\t\t\t}\n\t\t\t\ti++;\n\t\t\t\tif (jush.timeout && window.setTimeout && (new Date() - start) > jush.timeout) {\n\t\t\t\t\twindow.setTimeout(highlight, 100);\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\t}\n\t\t};\n\t\thighlight();\n\t},\n\n\tlink_manual: function (language, text) {\n\t\tvar code = document.createElement('code');\n\t\tcode.innerHTML = this.highlight(language, text);\n\t\tvar as = code.getElementsByTagName('a');\n\t\tfor (var i = 0; i < as.length; i++) {\n\t\t\tif (as[i].href) {\n\t\t\t\treturn as[i].href;\n\t\t\t}\n\t\t}\n\t\treturn '';\n\t},\n\n\tcreate_link: function (link, s, attrs) {\n\t\treturn '<a'\n\t\t\t+ (this.create_links && link ? ' href=\"' + link + '\" class=\"jush-help\"' : '')\n\t\t\t+ (typeof this.create_links == 'string' ? ' ' + this.create_links.replace(/^\\s+/, '') : '')\n\t\t\t+ (attrs || '')\n\t\t\t+ '>' + s + '</a>'\n\t\t;\n\t},\n\n\tkeywords_links: function (state, s) {\n\t\tif (/^js(_write|_code)+\$/.test(state)) {\n\t\t\tstate = 'js';\n\t\t}\n\t\tif (/^(php_quo_var|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state)) {\n\t\t\tstate = 'php2';\n\t\t}\n\t\tif (state == 'sql_code') {\n\t\t\tstate = 'sql';\n\t\t}\n\t\tif (this.links2 && this.links2[state]) {\n\t\t\tvar url = this.urls[state];\n\t\t\tvar links2 = this.links2[state];\n\t\t\ts = s.replace(links2, function (str, match1) {\n\t\t\t\tfor (var i=arguments.length - 4; i > 1; i--) {\n\t\t\t\t\tif (arguments[i]) {\n\t\t\t\t\t\tvar link = (/^https?:/.test(url[i-1]) || !url[i-1] ? url[i-1] : url[0].replace(/\\\$key/g, url[i-1]));\n\t\t\t\t\t\tswitch (state) {\n\t\t\t\t\t\t\tcase 'php': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'php_new': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()).replace(/\\\\/g, '-'); break; // toLowerCase() - case sensitive after #\n\t\t\t\t\t\t\tcase 'phpini': link = link.replace(/\\\$1/g, (/^suhosin\\./.test(arguments[i])) ? arguments[i] : arguments[i].toLowerCase().replace(/_/g, '-')); break;\n\t\t\t\t\t\t\tcase 'php_doc': link = link.replace(/\\\$1/g, arguments[i].replace(/^\\W+/, '')); break;\n\t\t\t\t\t\t\tcase 'js_doc': link = link.replace(/\\\$1/g, arguments[i].replace(/^\\W*(.)/, function (match, p1) { return p1.toUpperCase(); })); break;\n\t\t\t\t\t\t\tcase 'http': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sql': link = link.replace(/\\\$1/g, arguments[i].replace(/\\b(ALTER|CREATE|DROP|RENAME|SHOW)\\s+SCHEMA\\b/, '\$1 DATABASE').toLowerCase().replace(/\\s+|_/g, '-')); break;\n\t\t\t\t\t\t\tcase 'sqlset': link = link.replace(/\\\$1/g, (links2.test(arguments[i].replace(/_/g, '-')) ? arguments[i].replace(/_/g, '-') : arguments[i]).toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sqlstatus': link = link.replace(/\\\$1/g, (/mariadb/.test(url[0]) ? arguments[i].toLowerCase() : arguments[i])); break;\n\t\t\t\t\t\t\tcase 'sqlite': link = link.replace(/\\\$1/g, arguments[i].toLowerCase().replace(/\\s+/g, '')); break;\n\t\t\t\t\t\t\tcase 'sqliteset': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sqlitestatus': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'pgsql': link = link.replace(/\\\$1/g, arguments[i].toLowerCase().replace(/\\s+/g, (i == 1 ? '-' : ''))); break;\n\t\t\t\t\t\t\tcase 'pgsqlset': link = link.replace(/\\\$1/g, arguments[i].replace(/_/g, '-').toUpperCase()); break;\n\t\t\t\t\t\t\tcase 'cnf': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'js': link = link.replace(/\\\$1/g, arguments[i].replace(/\\./g, '/')); break;\n\t\t\t\t\t\t\tdefault: link = link.replace(/\\\$1/g, arguments[i]).replace(/\\\\/g, '-');\n\t\t\t\t\t\t}\n\t\t\t\t\t\tvar title = '';\n\t\t\t\t\t\tif (jush.api[state]) {\n\t\t\t\t\t\t\ttitle = jush.api[state][(state == 'js' ? arguments[i] : arguments[i].toLowerCase())];\n\t\t\t\t\t\t}\n\t\t\t\t\t\treturn (match1 ? match1 : '') + jush.create_link(link, arguments[i], (title ? ' title=\"' + jush.htmlspecialchars_quo(title) + '\"' : '')) + (arguments[arguments.length - 3] ? arguments[arguments.length - 3] : '');\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t});\n\t\t}\n\t\tif (this.custom_links[state]) {\n\t\t\tif (Array.isArray(this.custom_links[state])) { // backwards compatibility\n\t\t\t\tvar url = this.custom_links[state][0];\n\t\t\t\tvar re = this.custom_links[state][1];\n\t\t\t\tthis.custom_links[state] = {};\n\t\t\t\tthis.custom_links[state][url] = re;\n\t\t\t}\n\t\t\tfor (var url in this.custom_links[state]) {\n\t\t\t\ts = s.replace(this.custom_links[state][url], function (str) {\n\t\t\t\t\tvar offset = arguments[arguments.length - 2];\n\t\t\t\t\tif (/<[^>]*\$/.test(s.substr(0, offset)) || /^[^<]*<\\/a>/.test(s.substr(offset))) {\n\t\t\t\t\t\treturn str; // don't create links inside tags\n\t\t\t\t\t}\n\t\t\t\t\treturn '<a href=\"' + jush.htmlspecialchars_quo(url.replace('\$&', encodeURIComponent(str))) + '\" class=\"jush-custom\">' + str + '</a>' // not create_link() - ignores create_links\n\t\t\t\t});\n\t\t\t}\n\t\t}\n\t\treturn s;\n\t},\n\n\tbuild_regexp: function (key, tr1) {\n\t\tvar re = [ ];\n\t\tsubpatterns = [ '' ];\n\t\tfor (var k in tr1) {\n\t\t\tvar in_bra = false;\n\t\t\tsubpatterns.push(k);\n\t\t\tvar s = tr1[k].source.replace(/\\\\.|\\((?!\\?)|\\[|]|([a-z])(?:-([a-z]))?/gi, function (str, match1, match2) {\n\t\t\t\t// count capturing subpatterns\n\t\t\t\tif (str == (in_bra ? ']' : '[')) {\n\t\t\t\t\tin_bra = !in_bra;\n\t\t\t\t}\n\t\t\t\tif (str == '(') {\n\t\t\t\t\tsubpatterns.push(k);\n\t\t\t\t}\n\t\t\t\tif (match1 && tr1[k].ignoreCase) {\n\t\t\t\t\tif (in_bra) {\n\t\t\t\t\t\treturn str.toLowerCase() + str.toUpperCase();\n\t\t\t\t\t}\n\t\t\t\t\treturn '[' + match1.toLowerCase() + match1.toUpperCase() + ']' + (match2 ? '-[' + match2.toLowerCase() + match2.toUpperCase() + ']' : '');\n\t\t\t\t}\n\t\t\t\treturn str;\n\t\t\t});\n\t\t\tre.push('(' + s + ')');\n\t\t}\n\t\tthis.subpatterns[key] = subpatterns;\n\t\tthis.regexps[key] = new RegExp(re.join('|'), 'g');\n\t},\n\n\thighlight_states: function (states, text, in_php, escape) {\n\t\tif (!this.regexps) {\n\t\t\tthis.regexps = { };\n\t\t\tfor (var key in this.tr) {\n\t\t\t\tthis.build_regexp(key, this.tr[key]);\n\t\t\t}\n\t\t} else {\n\t\t\tfor (var key in this.tr) {\n\t\t\t\tthis.regexps[key].lastIndex = 0;\n\t\t\t}\n\t\t}\n\t\tvar state = states[states.length - 1];\n\t\tif (!this.tr[state]) {\n\t\t\treturn [ this.htmlspecialchars(text), states ];\n\t\t}\n\t\tvar ret = [ ]; // return\n\t\tfor (var i=1; i < states.length; i++) {\n\t\t\tret.push('<span class=\"jush-' + states[i] + '\">');\n\t\t}\n\t\tvar match;\n\t\tvar child_states = [ ];\n\t\tvar s_states;\n\t\tvar start = 0;\n\t\twhile (start < text.length && (match = this.regexps[state].exec(text))) {\n\t\t\tif (states[0] != 'htm' && /^<\\/(script|style)>\$/i.test(match[0])) {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\tvar key, m = [ ];\n\t\t\tfor (var i = match.length; i--; ) {\n\t\t\t\tif (match[i] || !match[0].length) { // WScript returns empty string even for non matched subexpressions\n\t\t\t\t\tkey = this.subpatterns[state][i];\n\t\t\t\t\twhile (this.subpatterns[state][i - 1] == key) {\n\t\t\t\t\t\ti--;\n\t\t\t\t\t}\n\t\t\t\t\twhile (this.subpatterns[state][i] == key) {\n\t\t\t\t\t\tm.push(match[i]);\n\t\t\t\t\t\ti++;\n\t\t\t\t\t}\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\t}\n\t\t\tif (!key) {\n\t\t\t\treturn [ 'regexp not found', [ ] ];\n\t\t\t}\n\n\t\t\tif (in_php && key == 'php') {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\t//~ console.log(states + ' (' + key + '): ' + text.substring(start).replace(/\\n/g, '\\\\n'));\n\t\t\tvar out = (key.charAt(0) == '_');\n\t\t\tvar division = match.index + (key == 'php_halt2' ? match[0].length : 0);\n\t\t\tvar s = text.substring(start, division);\n\n\t\t\t// highlight children\n\t\t\tvar prev_state = states[states.length - 2];\n\t\t\tif (/^(att_quo|att_apo|att_val)\$/.test(state) && (/^(att_js|att_css|att_http)\$/.test(prev_state) || /^\\s*javascript:/i.test(s))) { // javascript: - easy but without own state //! should be checked only in %URI;\n\t\t\t\tchild_states.unshift(prev_state == 'att_css' ? 'css_pro' : (prev_state == 'att_http' ? 'http' : 'js'));\n\t\t\t\ts_states = this.highlight_states(child_states, this.html_entity_decode(s), true, (state == 'att_apo' ? this.htmlspecialchars_apo : (state == 'att_quo' ? this.htmlspecialchars_quo : this.htmlspecialchars_quo_apo)));\n\t\t\t} else if (state == 'css_js' || state == 'cnf_http' || state == 'cnf_phpini' || state == 'sql_sqlset' || state == 'sqlite_sqliteset' || state == 'pgsql_pgsqlset') {\n\t\t\t\tchild_states.unshift(state.replace(/^[^_]+_/, ''));\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'php_quo' || state == 'php_apo') && /^(php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_phpini|php_http|php_mail)\$/.test(prev_state)) {\n\t\t\t\tchild_states.unshift(prev_state.substr(4));\n\t\t\t\ts_states = this.highlight_states(child_states, this.stripslashes(s), true, (state == 'php_apo' ? this.addslashes_apo : this.addslashes_quo));\n\t\t\t} else if (key == 'php_halt2') {\n\t\t\t\tchild_states.unshift('htm');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'apo' || state == 'quo') && prev_state == 'js_write_code') {\n\t\t\t\tchild_states.unshift('htm');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'apo' || state == 'quo') && prev_state == 'js_http_code') {\n\t\t\t\tchild_states.unshift('http');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if (((state == 'php_quo' || state == 'php_apo') && prev_state == 'php_echo') || (state == 'php_eot2' && states[states.length - 3] == 'php_echo')) {\n\t\t\t\tvar i;\n\t\t\t\tfor (i=states.length; i--; ) {\n\t\t\t\t\tprev_state = states[i];\n\t\t\t\t\tif (prev_state.substring(0, 3) != 'php' && prev_state != 'att_quo' && prev_state != 'att_apo' && prev_state != 'att_val') {\n\t\t\t\t\t\tbreak;\n\t\t\t\t\t}\n\t\t\t\t\tprev_state = '';\n\t\t\t\t}\n\t\t\t\tvar f = (state == 'php_eot2' ? this.addslashes : (state == 'php_apo' ? this.addslashes_apo : this.addslashes_quo));\n\t\t\t\ts = this.stripslashes(s);\n\t\t\t\tif (/^(att_js|att_css|att_http)\$/.test(prev_state)) {\n\t\t\t\t\tvar g = (states[i+1] == 'att_quo' ? this.htmlspecialchars_quo : (states[i+1] == 'att_apo' ? this.htmlspecialchars_apo : this.htmlspecialchars_quo_apo));\n\t\t\t\t\tchild_states.unshift(prev_state == 'att_js' ? 'js' : prev_state.substr(4));\n\t\t\t\t\ts_states = this.highlight_states(child_states, this.html_entity_decode(s), true, function (string) { return f(g(string)); });\n\t\t\t\t} else if (prev_state && child_states) {\n\t\t\t\t\tchild_states.unshift(prev_state);\n\t\t\t\t\ts_states = this.highlight_states(child_states, s, true, f);\n\t\t\t\t} else {\n\t\t\t\t\ts = this.htmlspecialchars(s);\n\t\t\t\t\ts_states = [ (escape ? escape(s) : s), (!out || !/^(att_js|att_css|att_http|css_js|js_write_code|js_http_code|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state) ? child_states : [ ]) ];\n\t\t\t\t}\n\t\t\t} else {\n\t\t\t\ts = this.htmlspecialchars(s);\n\t\t\t\ts_states = [ (escape ? escape(s) : s), (!out || !/^(att_js|att_css|att_http|css_js|js_write_code|js_http_code|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state) ? child_states : [ ]) ]; // reset child states when leaving construct\n\t\t\t}\n\t\t\ts = s_states[0];\n\t\t\tchild_states = s_states[1];\n\t\t\ts = this.keywords_links(state, s);\n\t\t\tret.push(s);\n\n\t\t\ts = text.substring(division, match.index + match[0].length);\n\t\t\ts = (m.length < 3 ? (s ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(s) : s) + '</span>' : '') : (m[1] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[1]) : m[1]) + '</span>' : '') + this.htmlspecialchars(escape ? escape(m[2]) : m[2]) + (m[3] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[3]) : m[3]) + '</span>' : ''));\n\t\t\tif (!out) {\n\t\t\t\tif (this.links && this.links[key] && m[2]) {\n\t\t\t\t\tif (/^tag/.test(key)) {\n\t\t\t\t\t\tthis.last_tag = m[2].toLowerCase();\n\t\t\t\t\t}\n\t\t\t\t\tvar link = m[2].toLowerCase();\n\t\t\t\t\tvar k_link = '';\n\t\t\t\t\tfor (var k in this.links[key]) {\n\t\t\t\t\t\tvar m2 = this.links[key][k].exec(m[2]);\n\t\t\t\t\t\tif (m2) {\n\t\t\t\t\t\t\tif (m2[1]) {\n\t\t\t\t\t\t\t\tlink = m2[1].toLowerCase().replace(/\\\\/g, '-'); // \\ is PHP namespace;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t\tk_link = k;\n\t\t\t\t\t\t\tif (key != 'att') {\n\t\t\t\t\t\t\t\tbreak;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t\tif (key == 'php_met') {\n\t\t\t\t\t\tthis.last_class = (k_link && !/^(self|parent|static|dir)\$/i.test(link) ? link : '');\n\t\t\t\t\t}\n\t\t\t\t\tif (k_link) {\n\t\t\t\t\t\ts = (m[1] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[1]) : m[1]) + '</span>' : '');\n\t\t\t\t\t\ts += this.create_link(\n\t\t\t\t\t\t\t(/^https?:/.test(k_link) ? k_link : this.urls[key].replace(/\\\$key/, k_link))\n\t\t\t\t\t\t\t\t.replace(/\\\$val/, (/^https?:/.test(k_link) ? link.toLowerCase() : link))\n\t\t\t\t\t\t\t\t.replace(/\\\$tag/, this.last_tag),\n\t\t\t\t\t\t\tthis.htmlspecialchars(escape ? escape(m[2]) : m[2])); //! use jush.api\n\t\t\t\t\t\ts += (m[3] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[3]) : m[3]) + '</span>' : '');\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t\tret.push('<span class=\"jush-' + key + '\">', s);\n\t\t\t\tstates.push(key);\n\t\t\t\tif (state == 'php_eot') {\n\t\t\t\t\tthis.tr.php_eot2._2 = new RegExp('(\\n)(' + match[1] + ')(;?\\n)');\n\t\t\t\t\tthis.build_regexp('php_eot2', (match[2] == \"'\" ? { _2: this.tr.php_eot2._2 } : this.tr.php_eot2));\n\t\t\t\t} else if (state == 'pgsql_eot') {\n\t\t\t\t\tthis.tr.pgsql_eot2._2 = new RegExp('\\\\\$' + match[0].replace(/\\\$/, '\\\\\$'));\n\t\t\t\t\tthis.build_regexp('pgsql_eot2', this.tr.pgsql_eot2);\n\t\t\t\t}\n\t\t\t} else {\n\t\t\t\tif (state == 'php_met' && this.last_class) {\n\t\t\t\t\tvar title = (jush.api['php2'] ? jush.api['php2'][(this.last_class + '::' + s).toLowerCase()] : '');\n\t\t\t\t\ts = this.create_link(this.urls[state].replace(/\\\$key/, this.last_class) + '.' + s.toLowerCase(), s, (title ? ' title=\"' + this.htmlspecialchars_quo(title) + '\"' : ''));\n\t\t\t\t}\n\t\t\t\tret.push(s);\n\t\t\t\tfor (var i = Math.min(states.length, +key.substr(1)); i--; ) {\n\t\t\t\t\tret.push('</span>');\n\t\t\t\t\tstates.pop();\n\t\t\t\t}\n\t\t\t}\n\t\t\tstart = match.index + match[0].length;\n\t\t\tif (!states.length) { // out of states\n\t\t\t\tbreak;\n\t\t\t}\n\t\t\tstate = states[states.length - 1];\n\t\t\tthis.regexps[state].lastIndex = start;\n\t\t}\n\t\tret.push(this.keywords_links(state, this.htmlspecialchars(text.substring(start))));\n\t\tfor (var i=1; i < states.length; i++) {\n\t\t\tret.push('</span>');\n\t\t}\n\t\tstates.shift();\n\t\treturn [ ret.join(''), states ];\n\t},\n\n\t/** Replace <&> by HTML entities\n\t* @param string\n\t* @return string\n\t*/\n\thtmlspecialchars: function (string) {\n\t\treturn string.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');\n\t},\n\n\thtmlspecialchars_quo: function (string) {\n\t\treturn jush.htmlspecialchars(string).replace(/\"/g, '&quot;'); // jush - this.htmlspecialchars_quo is passed as reference\n\t},\n\n\thtmlspecialchars_apo: function (string) {\n\t\treturn jush.htmlspecialchars(string).replace(/'/g, '&#39;');\n\t},\n\n\thtmlspecialchars_quo_apo: function (string) {\n\t\treturn jush.htmlspecialchars_quo(string).replace(/'/g, '&#39;');\n\t},\n\n\t/** Decode HTML entities\n\t* @param string\n\t* @return string\n\t*/\n\thtml_entity_decode: function (string) {\n\t\treturn string.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '\"').replace(/&nbsp;/g, '\\u00A0').replace(/&#(?:([0-9]+)|x([0-9a-f]+));/gi, function (str, p1, p2) { //! named entities\n\t\t\treturn String.fromCharCode(p1 ? p1 : parseInt(p2, 16));\n\t\t}).replace(/&amp;/g, '&');\n\t},\n\n\t/** Add backslash before backslash\n\t* @param string\n\t* @return string\n\t*/\n\taddslashes: function (string) {\n\t\treturn string.replace(/\\\\/g, '\\\\\$&');\n\t},\n\n\taddslashes_apo: function (string) {\n\t\treturn string.replace(/[\\\\']/g, '\\\\\$&');\n\t},\n\n\taddslashes_quo: function (string) {\n\t\treturn string.replace(/[\\\\\"]/g, '\\\\\$&');\n\t},\n\n\t/** Remove backslash before \\\"'\n\t* @param string\n\t* @return string\n\t*/\n\tstripslashes: function (string) {\n\t\treturn string.replace(/\\\\([\\\\\"'])/g, '\$1');\n\t}\n};\n\n\n\njush.tr = { // transitions - key: go inside this state, _2: go outside 2 levels (number alone is put to the beginning in Chrome)\n\t// regular expressions matching empty string could be used only in the last key\n\tquo: { php: jush.php, esc: /\\\\/, _1: /\"/ },\n\tapo: { php: jush.php, esc: /\\\\/, _1: /'/ },\n\tcom: { php: jush.php, _1: /\\*\\// },\n\tcom_nest: { com_nest: /\\/\\*/, _1: /\\*\\// },\n\tphp: { _1: /\\?>/ }, // overwritten by jush-php.js\n\tesc: { _1: /./ }, //! php_quo allows [0-7]{1,3} and x[0-9A-Fa-f]{1,2}\n\tone: { _1: /(?=\\n)/ },\n\tnum: { _1: /()/ },\n\n\tsql_apo: { esc: /\\\\/, _0: /''/, _1: /'/ },\n\tsql_quo: { esc: /\\\\/, _0: /\"\"/, _1: /\"/ },\n\tsql_var: { _1: /(?=[^_.\$a-zA-Z0-9])/ },\n\tsqlite_apo: { _0: /''/, _1: /'/ },\n\tsqlite_quo: { _0: /\"\"/, _1: /\"/ },\n\tbac: { _1: /`/ },\n\tbra: { _1: /]/ }\n};\n\n// string: \$key stands for key in jush.links, \$val stands for found string\n// array: [0] is base, other elements correspond to () in jush.links2, \$key stands for text of selected element, \$1 stands for found string\njush.urls = { };\njush.links = { };\njush.links2 = { }; // first and last () is used as delimiter\n/** Get callback for autocompletition\n* @param string escaped empty identifier, e.g. `` for MySQL or [] for MS SQL\n* @param Object<string, Array<string>> keys are table names, values are lists of columns\n* @return Function see autocomplete()\n*/\njush.autocompleteSql = function (esc, tablesColumns) {\n\t/**\n\t* key: regular expression; ' ' will be expanded to '\\\\s+', '\\\\w' to esc[0]+'?\\\\w'+esc[1]+'?', '\$' will be appended\n\t* value: list of autocomplete words; '?' means to not use the word if it's already in the current query\n\t*/\n\tconst keywordsDefault = {\n\t\t'^': ['SELECT', 'INSERT INTO', 'UPDATE', 'DELETE FROM', 'EXPLAIN'],\n\t\t'^EXPLAIN ': ['SELECT'],\n\t\t'^INSERT ': ['IGNORE'],\n\t\t'^INSERT .+\\\\) ': ['?VALUES', 'ON DUPLICATE KEY UPDATE'],\n\t\t'^UPDATE \\\\w+ ': ['SET'],\n\t\t'^UPDATE \\\\w+ SET .+ ': ['?WHERE'],\n\t\t'^DELETE FROM \\\\w+ ': ['WHERE'],\n\t\t' JOIN \\\\w+(( AS)? (?!(ON|USING|AS) )\\\\w+)? ': ['ON', 'USING'],\n\t\t'\\\\bSELECT ': ['*', 'DISTINCT'],\n\t\t'\\\\bSELECT .+ ': ['?FROM'],\n\t\t'\\\\bSELECT (?!.* (WHERE|GROUP BY|HAVING|ORDER BY|LIMIT) ).+ FROM .+ ': ['INNER JOIN', 'LEFT JOIN', '?WHERE'],\n\t\t'\\\\bSELECT (?!.* (HAVING|ORDER BY|LIMIT|OFFSET) ).+ FROM .+ ': ['?GROUP BY'],\n\t\t'\\\\bSELECT (?!.* (ORDER BY|LIMIT|OFFSET) ).+ FROM .+ ': ['?HAVING'],\n\t\t'\\\\bSELECT (?!.* (LIMIT|OFFSET) ).+ FROM .+ ': ['?ORDER BY'], // this matches prefixes without LIMIT|OFFSET and offers ORDER BY if it's not already used in prefix or suffix\n\t\t'\\\\bSELECT (?!.* (OFFSET) ).+ FROM .+ ': ['?LIMIT', '?OFFSET'],\n\t\t' ORDER BY (?!.* (LIMIT|OFFSET) ).+ ': ['DESC'],\n\t};\n\t\n\t/** Get list of strings for autocompletion\n\t* @param string\n\t* @param string\n\t* @param string\n\t* @return Object<string, number> keys are words, values are offsets\n\t*/\n\tfunction autocomplete(state, before, after) {\n\t\tif (/^(one|com|sql_apo|sqlite_apo)\$/.test(state)) {\n\t\t\treturn {};\n\t\t}\n\t\tbefore = before\n\t\t\t.replace(/\\/\\*.*?\\*\\/|\\s--[^\\n]*|'[^']+'/s, '') // strip comments and strings\n\t\t\t.replace(/.*;/s, '') // strip previous query\n\t\t\t.trimStart()\n\t\t;\n\t\tafter = after.replace(/;.*/s, ''); // strip next query\n\t\tconst query = before + after;\n\t\tconst allTables = Object.keys(tablesColumns);\n\t\tconst usedTables = findTables(query); // tables used by the current query\n\t\tconst uniqueColumns = {};\n\t\tfor (const table of Object.values(usedTables)) {\n\t\t\tfor (const column of tablesColumns[table]) {\n\t\t\t\tuniqueColumns[column] = 0;\n\t\t\t}\n\t\t}\n\t\tconst columns = Object.keys(uniqueColumns);\n\t\tif (columns.length > 50) {\n\t\t\tcolumns.length = 0;\n\t\t}\n\t\tif (Object.keys(usedTables).length > 1) {\n\t\t\tfor (const alias in usedTables) {\n\t\t\t\tcolumns.push(alias + '.');\n\t\t\t}\n\t\t}\n\t\t\n\t\tconst preferred = {\n\t\t\t'\\\\b(FROM|INTO|^UPDATE|JOIN) ': allTables, // all tables including the current ones (self-join)\n\t\t\t'\\\\b(^INSERT|USING) [^(]*\\\\(([^)]+, )?': columns, // offer columns right after '(' or after ','\n\t\t\t'(^UPDATE .+ SET| DUPLICATE KEY UPDATE| BY) (.+, )?': columns,\n\t\t\t' (WHERE|HAVING|AND|OR|ON|=) ': columns,\n\t\t};\n\t\tkeywordsDefault['\\\\bSELECT( DISTINCT)? (?!.* FROM )(.+, )?'] = columns; // this is not in preferred because we prefer '*'\n\t\t\n\t\tconst context = before.replace(escRe('[\\\\w`]+\$'), ''); // in 'UPDATE tab.`co', context is 'UPDATE tab.'\n\t\tbefore = before.replace(escRe('.*[^\\\\w`]', 's'), ''); // in 'UPDATE tab.`co', before is '`co'\n\t\t\n\t\tconst thisColumns = []; // columns in the current table ('table.')\n\t\tconst match = context.match(escRe('`?(\\\\w+)`?\\\\.\$'));\n\t\tif (match) {\n\t\t\tlet table = match[1];\n\t\t\tif (!tablesColumns[table]) {\n\t\t\t\ttable = usedTables[table];\n\t\t\t}\n\t\t\tif (tablesColumns[table]) {\n\t\t\t\tthisColumns.push(...tablesColumns[table]);\n\t\t\t\tpreferred['\\\\.'] = thisColumns;\n\t\t\t}\n\t\t}\n\n\t\tif (query.includes(esc[0]) && !/^\\w/.test(before)) { // if there's any ` in the query, use ` everywhere unless the user starts typing letters\n\t\t\tallTables.forEach(addEsc);\n\t\t\tcolumns.forEach(addEsc);\n\t\t\tthisColumns.forEach(addEsc);\n\t\t}\n\t\t\n\t\tconst ac = {};\n\t\tfor (const keywords of [preferred, keywordsDefault]) {\n\t\t\tfor (const re in keywords) {\n\t\t\t\tif (context.match(escRe(re.replace(/ /g, '\\\\s+').replace(/\\\\w\\+/g, '`?\\\\w+`?') + '\$', 'is'))) {\n\t\t\t\t\tfor (let keyword of keywords[re]) {\n\t\t\t\t\t\tif (keyword[0] == '?') {\n\t\t\t\t\t\t\tkeyword = keyword.substring(1);\n\t\t\t\t\t\t\tif (query.match(new RegExp('\\\\s+' + keyword + '\\\\s+', 'i'))) {\n\t\t\t\t\t\t\t\tcontinue;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t\tif (keyword.length > before.length && keyword.toUpperCase().startsWith(before.toUpperCase())) {\n\t\t\t\t\t\t\tconst isCol = (keywords[re] == columns || keywords[re] == thisColumns);\n\t\t\t\t\t\t\tac[keyword + (isCol ? '' : ' ')] = before.length;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t\t\n\t\treturn ac;\n\t}\n\t\n\tfunction addEsc(val, key, array) {\n\t\tarray[key] = esc[0] + val.replace(/\\.?\$/, esc[1] + '\$&');\n\t}\n\n\t/** Change odd ` to esc[0], even to esc[1] */\n\tfunction escRe(re, flags) {\n\t\tlet i = 0;\n\t\treturn new RegExp(re.replace(/`/g, () => (esc[0] == '[' ? '\\\\' : '') + esc[i++ % 2]), flags);\n\t}\n\n\t/** @return Object<string, string> key is alias, value is actual table */\n\tfunction findTables(query) {\n\t\tconst matches = query.matchAll(escRe('\\\\b(FROM|JOIN|INTO|UPDATE)\\\\s+(\\\\w+|`.+?`)((\\\\s+AS)?\\\\s+((?!(LEFT|INNER|JOIN|ON|USING|WHERE|GROUP|HAVING|ORDER|LIMIT)\\\\b)\\\\w+|`.+?`))?', 'gi')); //! handle `abc``def`\n\t\tconst result = {};\n\t\tfor (const match of matches) {\n\t\t\tconst table = match[2].replace(escRe('^`|`\$', 'g'), '');\n\t\t\tconst alias = (match[5] ? match[5].replace(escRe('^`|`\$', 'g'), '') : table);\n\t\t\tif (tablesColumns[table]) {\n\t\t\t\tresult[alias] = table;\n\t\t\t}\n\t\t}\n\t\tif (!Object.keys(result).length) {\n\t\t\tfor (const table in tablesColumns) {\n\t\t\t\tresult[table] = table;\n\t\t\t}\n\t\t}\n\t\treturn result;\n\t}\n\n\t// we open the autocomplete on word character, space, '(', '.' and '`'; textarea also triggers it on Backspace and Ctrl+Space\n\tautocomplete.openBy = escRe('^[\\\\w`(. ]\$'); //! ignore . in 1.23\n\n\treturn autocomplete;\n};\njush.textarea = (function () {\n\t//! IE sometimes inserts empty <p> in start of a string when newline is entered inside\n\t\n\tfunction findSelPos(pre) {\n\t\tvar sel = getSelection();\n\t\tif (sel.rangeCount) {\n\t\t\tvar range = sel.getRangeAt(0);\n\t\t\treturn findPosition(pre, range.startContainer, range.startOffset);\n\t\t}\n\t}\n\n\tfunction findPosition(el, container, offset) {\n\t\tvar pos = { pos: 0 };\n\t\tfindPositionRecurse(el, container, offset, pos);\n\t\treturn pos.pos;\n\t}\n\n\tfunction findPositionRecurse(child, container, offset, pos) {\n\t\tif (child.nodeType == 3) {\n\t\t\tif (child == container) {\n\t\t\t\tpos.pos += offset;\n\t\t\t\treturn true;\n\t\t\t}\n\t\t\tpos.pos += child.textContent.length;\n\t\t} else if (child == container) {\n\t\t\tfor (var i = 0; i < offset; i++) {\n\t\t\t\tfindPositionRecurse(child.childNodes[i], container, offset, pos);\n\t\t\t}\n\t\t\treturn true;\n\t\t} else {\n\t\t\tif (/^(br|div)\$/i.test(child.tagName)) {\n\t\t\t\tpos.pos++;\n\t\t\t}\n\t\t\tfor (var i = 0; i < child.childNodes.length; i++) {\n\t\t\t\tif (findPositionRecurse(child.childNodes[i], container, offset, pos)) {\n\t\t\t\t\treturn true;\n\t\t\t\t}\n\t\t\t}\n\t\t\tif (/^p\$/i.test(child.tagName)) {\n\t\t\t\tpos.pos++;\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction findOffset(el, pos) {\n\t\treturn findOffsetRecurse(el, { pos: pos });\n\t}\n\t\n\tfunction findOffsetRecurse(child, pos) {\n\t\tif (child.nodeType == 3) { // 3 - TEXT_NODE\n\t\t\tif (child.textContent.length >= pos.pos) {\n\t\t\t\treturn { container: child, offset: pos.pos };\n\t\t\t}\n\t\t\tpos.pos -= child.textContent.length;\n\t\t} else {\n\t\t\tfor (var i = 0; i < child.childNodes.length; i++) {\n\t\t\t\tif (/^br\$/i.test(child.childNodes[i].tagName)) {\n\t\t\t\t\tif (!pos.pos) {\n\t\t\t\t\t\treturn { container: child, offset: i };\n\t\t\t\t\t}\n\t\t\t\t\tpos.pos--;\n\t\t\t\t\tif (!pos.pos && i == child.childNodes.length - 1) { // last invisible <br>\n\t\t\t\t\t\treturn { container: child, offset: i };\n\t\t\t\t\t}\n\t\t\t\t} else {\n\t\t\t\t\tvar result = findOffsetRecurse(child.childNodes[i], pos);\n\t\t\t\t\tif (result) {\n\t\t\t\t\t\treturn result;\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction setSelPos(pre, pos) {\n\t\tif (pos) {\n\t\t\tvar start = findOffset(pre, pos);\n\t\t\tif (start) {\n\t\t\t\tvar range = document.createRange();\n\t\t\t\trange.setStart(start.container, start.offset);\n\t\t\t\tvar sel = getSelection();\n\t\t\t\tsel.removeAllRanges();\n\t\t\t\tsel.addRange(range);\n\t\t\t}\n\t\t}\n\t}\n\n\tfunction setText(pre, text, end) {\n\t\tvar lang = 'txt';\n\t\tif (text.length < 1e4) { // highlighting is slow with most languages\n\t\t\tvar match = /(^|\\s)(?:jush|language)-(\\S+)/.exec(pre.jushTextarea.className);\n\t\t\tlang = (match ? match[2] : 'htm');\n\t\t}\n\t\tvar html = jush.highlight(lang, text).replace(/\\n/g, '<br>');\n\t\tsetHTML(pre, html, text, end);\n\t\tif (openAc) {\n\t\t\topenAutocomplete(pre);\n\t\t\topenAc = false;\n\t\t} else {\n\t\t\tcloseAutocomplete();\n\t\t}\n\t}\n\t\n\tfunction setHTML(pre, html, text, pos) {\n\t\tpre.innerHTML = html;\n\t\tpre.lastHTML = pre.innerHTML; // not html because IE reformats the string\n\t\tpre.jushTextarea.value = text;\n\t\tsetSelPos(pre, pos);\n\t}\n\t\n\tfunction keydown(event) {\n\t\tconst ctrl = (event.ctrlKey || event.metaKey);\n\t\tif (!event.altKey) {\n\t\t\tif (!ctrl && acEl.options.length) {\n\t\t\t\tconst select =\n\t\t\t\t\t(event.key == 'ArrowDown' ? Math.min(acEl.options.length - 1, acEl.selectedIndex + 1) :\n\t\t\t\t\t(event.key == 'ArrowUp' ? Math.max(0, acEl.selectedIndex - 1) :\n\t\t\t\t\t(event.key == 'PageDown' ? Math.min(acEl.options.length - 1, acEl.selectedIndex + acEl.size) :\n\t\t\t\t\t(event.key == 'PageUp' ? Math.max(0, acEl.selectedIndex - acEl.size) :\n\t\t\t\t\tnull))))\n\t\t\t\t;\n\t\t\t\tif (select !== null) {\n\t\t\t\t\tacEl.selectedIndex = select;\n\t\t\t\t\treturn false;\n\t\t\t\t}\n\t\t\t\tif (/^(Enter|Tab)\$/.test(event.key) && !event.shiftKey) {\n\t\t\t\t\tinsertAutocomplete(this);\n\t\t\t\t\treturn false;\n\t\t\t\t}\n\t\t\t}\n\t\t\t\n\t\t\tif (ctrl) {\n\t\t\t\tif (event.key == ' ') {\n\t\t\t\t\topenAutocomplete(this);\n\t\t\t\t}\n\t\t\t} else if (autocomplete.openBy && (autocomplete.openBy.test(event.key) || event.key == 'Backspace' || (event.key == 'Enter' && event.shiftKey))) {\n\t\t\t\topenAc = true;\n\t\t\t} else if (/^(Escape|ArrowLeft|ArrowRight|Home|End)\$/.test(event.key)) {\n\t\t\t\tcloseAutocomplete();\n\t\t\t}\n\t\t}\n\t\t\n\t\tif (ctrl && !event.altKey) {\n\t\t\tvar isUndo = (event.keyCode == 90); // 90 - z\n\t\t\tvar isRedo = (event.keyCode == 89 || (event.keyCode == 90 && event.shiftKey)); // 89 - y\n\t\t\tif (isUndo || isRedo) {\n\t\t\t\tif (isRedo) {\n\t\t\t\t\tif (this.jushUndoPos + 1 < this.jushUndo.length) {\n\t\t\t\t\t\tthis.jushUndoPos++;\n\t\t\t\t\t\tvar undo = this.jushUndo[this.jushUndoPos];\n\t\t\t\t\t\tsetText(this, undo.text, undo.end)\n\t\t\t\t\t}\n\t\t\t\t} else if (this.jushUndoPos >= 0) {\n\t\t\t\t\tthis.jushUndoPos--;\n\t\t\t\t\tvar undo = this.jushUndo[this.jushUndoPos] || { html: '', text: '' };\n\t\t\t\t\tsetText(this, undo.text, this.jushUndo[this.jushUndoPos + 1].start);\n\t\t\t\t}\n\t\t\t\treturn false;\n\t\t\t}\n\t\t} else {\n\t\t\tsetLastPos(this);\n\t\t}\n\t}\n\t\n\tconst maxSize = 8;\n\tconst acEl = document.createElement('select');\n\tacEl.size = maxSize;\n\tacEl.className = 'jush-autocomplete';\n\tacEl.style.position = 'absolute';\n\tacEl.style.zIndex = 1;\n\tacEl.onclick = () => {\n\t\tinsertAutocomplete(pre);\n\t};\n\topenAc = false;\n\tcloseAutocomplete();\n\n\tfunction findState(node) {\n\t\tlet match;\n\t\twhile (node && (!/^(CODE|PRE)\$/.test(node.tagName) || !(match = node.className.match(/(^|\\s)jush-(\\w+)/)))) {\n\t\t\tnode = node.parentElement;\n\t\t}\n\t\treturn (match ? match[2] : '');\n\t}\n\n\tfunction openAutocomplete(pre) {\n\t\tconst prevSelected = acEl.options[acEl.selectedIndex];\n\t\tcloseAutocomplete();\n\t\tconst sel = getSelection();\n\t\tif (sel.rangeCount) {\n\t\t\tconst range = sel.getRangeAt(0);\n\t\t\tconst pos = findSelPos(pre);\n\t\t\tconst state = findState(range.startContainer);\n\t\t\tif (state) {\n\t\t\t\tconst ac = autocomplete(\n\t\t\t\t\tstate,\n\t\t\t\t\tpre.innerText.substring(0, pos),\n\t\t\t\t\tpre.innerText.substring(pos)\n\t\t\t\t);\n\t\t\t\tif (Object.keys(ac).length) {\n\t\t\t\t\tlet select = 0;\n\t\t\t\t\tfor (const word in ac) {\n\t\t\t\t\t\tconst option = document.createElement('option');\n\t\t\t\t\t\toption.value = ac[word];\n\t\t\t\t\t\toption.textContent = word;\n\t\t\t\t\t\tacEl.append(option);\n\t\t\t\t\t\tif (prevSelected && prevSelected.textContent == word) {\n\t\t\t\t\t\t\tselect = acEl.options.length - 1;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t\tacEl.selectedIndex = select;\n\t\t\t\t\tacEl.size = Math.min(Math.max(acEl.options.length, 2), maxSize);\n\t\t\t\t\tpositionAutocomplete();\n\t\t\t\t\tacEl.style.display = '';\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction positionAutocomplete() {\n\t\tconst sel = getSelection();\n\t\tif (sel.rangeCount && acEl.options.length) {\n\t\t\tconst pos = findSelPos(pre);\n\t\t\tconst range = sel.getRangeAt(0);\n\t\t\tconst range2 = range.cloneRange();\n\t\t\trange2.setStart(range.startContainer, Math.max(0, range.startOffset - acEl.options[0].value)); // autocompletions currently couldn't cross container boundary\n\t\t\tconst span = document.createElement('span'); // collapsed ranges have empty bounding rect\n\t\t\trange2.insertNode(span);\n\t\t\tacEl.style.left = span.offsetLeft + 'px';\n\t\t\tacEl.style.top = (span.offsetTop + 20) + 'px';\n\t\t\tspan.remove();\n\t\t\tsetSelPos(pre, pos); // required on iOS\n\t\t}\n\t}\n\t\n\tfunction closeAutocomplete() {\n\t\tacEl.options.length = 0;\n\t\tacEl.style.display = 'none';\n\t}\n\t\n\tfunction insertAutocomplete(pre) {\n\t\tconst sel = getSelection();\n\t\tconst range = sel.rangeCount && sel.getRangeAt(0);\n\t\tif (range) {\n\t\t\tconst insert = acEl.options[acEl.selectedIndex].textContent;\n\t\t\tconst offset = +acEl.options[acEl.selectedIndex].value;\n\t\t\tforceNewUndo = true;\n\t\t\tpre.lastPos = findSelPos(pre);\n\t\t\tconst start = findOffset(pre, pre.lastPos - offset);\n\t\t\tif (start) {\n\t\t\t\trange.setStart(start.container, start.offset);\n\t\t\t}\n\t\t\tdocument.execCommand('insertText', false, insert);\n\t\t\topenAutocomplete(pre);\n\t\t}\n\t}\n\t\n\tfunction setLastPos(pre) {\n\t\tif (pre.lastPos === undefined) {\n\t\t\tpre.lastPos = findSelPos(pre);\n\t\t}\n\t}\n\t\n\tvar forceNewUndo = true;\n\t\n\tfunction highlight(pre) {\n\t\tvar start = pre.lastPos;\n\t\tpre.lastPos = undefined;\n\t\tvar innerHTML = pre.innerHTML;\n\t\tif (innerHTML != pre.lastHTML) {\n\t\t\tvar end = findSelPos(pre);\n\t\t\tinnerHTML = innerHTML.replace(/<br>((<\\/[^>]+>)*<\\/?div>)(?!\$)/gi, function (all, rest) {\n\t\t\t\tif (end) {\n\t\t\t\t\tend--;\n\t\t\t\t}\n\t\t\t\treturn rest;\n\t\t\t});\n\t\t\tpre.innerHTML = innerHTML\n\t\t\t\t.replace(/<(br|div)\\b[^>]*>/gi, '\\n') // Firefox, Chrome\n\t\t\t\t.replace(/&nbsp;(<\\/[pP]\\b)/g, '\$1') // IE\n\t\t\t\t.replace(/<\\/p\\b[^>]*>(\$|<p\\b[^>]*>)/gi, '\\n') // IE\n\t\t\t\t.replace(/(&nbsp;)+\$/gm, '') // Chrome for some users\n\t\t\t;\n\t\t\tsetText(pre, pre.textContent.replace(/\\u00A0/g, ' '), end);\n\t\t\tpre.jushUndo.length = pre.jushUndoPos + 1;\n\t\t\tif (forceNewUndo || !pre.jushUndo.length || pre.jushUndo[pre.jushUndoPos].end !== start) {\n\t\t\t\tpre.jushUndo.push({ text: pre.jushTextarea.value, start: start, end: (forceNewUndo ? undefined : end) });\n\t\t\t\tpre.jushUndoPos++;\n\t\t\t\tforceNewUndo = false;\n\t\t\t} else {\n\t\t\t\tpre.jushUndo[pre.jushUndoPos].text = pre.jushTextarea.value;\n\t\t\t\tpre.jushUndo[pre.jushUndoPos].end = end;\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction input() {\n\t\thighlight(this);\n\t}\n\t\n\tfunction paste(event) {\n\t\tif (event.clipboardData) {\n\t\t\tsetLastPos(this);\n\t\t\tif (document.execCommand('insertHTML', false, jush.htmlspecialchars(event.clipboardData.getData('text')))) { // Opera doesn't support insertText\n\t\t\t\tevent.preventDefault();\n\t\t\t}\n\t\t\tforceNewUndo = true; // highlighted in input\n\t\t}\n\t}\n\t\n\tfunction click(event) {\n\t\tif ((event.ctrlKey || event.metaKey) && event.target.href) {\n\t\t\topen(event.target.href);\n\t\t}\n\t\tcloseAutocomplete();\n\t}\n\t\n\tlet pre;\n\tlet autocomplete = () => ({});\n\taddEventListener('resize', positionAutocomplete);\n\t\n\treturn function textarea(el, autocompleter) {\n\t\tif (!window.getSelection) {\n\t\t\treturn;\n\t\t}\n\t\tif (autocompleter) {\n\t\t\tautocomplete = autocompleter;\n\t\t}\n\t\tpre = document.createElement('pre');\n\t\tpre.contentEditable = true;\n\t\tpre.className = el.className + ' jush';\n\t\tpre.style.border = '1px inset #ccc';\n\t\tpre.style.width = el.clientWidth + 'px';\n\t\tpre.style.height = el.clientHeight + 'px';\n\t\tpre.style.padding = '3px';\n\t\tpre.style.overflow = 'auto';\n\t\tpre.style.resize = 'both';\n\t\tif (el.wrap != 'off') {\n\t\t\tpre.style.whiteSpace = 'pre-wrap';\n\t\t}\n\t\tpre.jushTextarea = el;\n\t\tpre.jushUndo = [ ];\n\t\tpre.jushUndoPos = -1;\n\t\tpre.onkeydown = keydown;\n\t\tpre.oninput = input;\n\t\tpre.onpaste = paste;\n\t\tpre.onclick = click;\n\t\tpre.appendChild(document.createTextNode(el.value));\n\t\thighlight(pre);\n\t\tif (el.spellcheck === false) {\n\t\t\tpre.spellcheck = false;\n\t\t}\n\t\tel.before(pre);\n\t\tel.before(acEl);\n\t\tif (document.activeElement === el) {\n\t\t\tpre.focus();\n\t\t\tif (!el.value) {\n\t\t\t\topenAutocomplete(pre);\n\t\t\t}\n\t\t}\n\t\tacEl.style.font = getComputedStyle(pre).font;\n\t\tel.style.display = 'none';\n\t\treturn pre;\n\t};\n})();\njush.tr.txt = { php: jush.php };\njush.tr.js = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_obj: /\\s*\\{/, _1: /}/, js_code: /()/ };\njush.tr.js_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, js_doc: /\\/\\*\\*/, com: /\\/\\*/, num: jush.num, js_write: /(\\b)(write(?:ln)?)(\\()/, js_http: /(\\.)(setRequestHeader|getResponseHeader)(\\()/, js: /\\{/, _3: /(<)(\\/script)(>)/i, _2: /}/, _1: /[^.\\])}\$\\w\\s]/ };\njush.tr.js_write = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_write_code: /()/ };\njush.tr.js_http = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_http_code: /()/ };\njush.tr.js_write_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_write: /\\(/, _2: /\\)/, _1: /[^\\])}\$\\w\\s]/ };\njush.tr.js_http_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_http: /\\(/, _2: /\\)/, _1: /[^\\])}\$\\w\\s]/ };\njush.tr.js_one = { php: jush.php, _1: /\\n/, _3: /(<)(\\/script)(>)/i };\njush.tr.js_reg = { php: jush.php, esc: /\\\\/, js_reg_bra: /\\[/, _1: /\\/[a-z]*/i }; //! highlight regexp\njush.tr.js_reg_bra = { php: jush.php, esc: /\\\\/, _1: /]/ };\njush.tr.js_doc = { _1: /\\*\\// };\njush.tr.js_arr = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_arr: /\\[/, js_obj: /\\{/, _1: /]/ };\njush.tr.js_obj = { php: jush.php, js_one: /\\s*\\/\\//, com: /\\s*\\/\\*/, js_val: /:/, _1: /\\s*}/, js_key: /()/ };\njush.tr.js_val = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_arr: /\\[/, js_obj: /\\{/, _1: /,|(?=})/ };\njush.tr.js_key = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, _1: /(?=[:}])/ };\njush.tr.js_bac = { php: jush.php, esc: /\\\\/, js: /\\\$\\{/, _1: /`/ };\n\njush.urls.js_write = 'https://developer.mozilla.org/en/docs/DOM/\$key.\$val';\njush.urls.js_http = 'https://www.w3.org/TR/XMLHttpRequest/#the-\$val-\$key';\njush.urls.js = ['https://developer.mozilla.org/en/\$key',\n\t'JavaScript/Reference/Global_Objects/\$1',\n\t'JavaScript/Reference/Statements/\$1',\n\t'JavaScript/Reference/Statements/do...while',\n\t'JavaScript/Reference/Statements/if...else',\n\t'JavaScript/Reference/Statements/try...catch',\n\t'JavaScript/Reference/Operators/Special/\$1',\n\t'DOM/document.\$1', 'DOM/element.\$1', 'DOM/event.\$1', 'DOM/form.\$1', 'DOM/table.\$1', 'DOM/window.\$1',\n\t'https://www.w3.org/TR/XMLHttpRequest/',\n\t'JavaScript/Reference/Global_Objects/Array.\$1',\n\t'JavaScript/Reference/Global_Objects/Array\$1',\n\t'JavaScript/Reference/Global_Objects/Date\$1',\n\t'JavaScript/Reference/Global_Objects/Function\$1',\n\t'JavaScript/Reference/Global_Objects/Number\$1',\n\t'JavaScript/Reference/Global_Objects/RegExp\$1',\n\t'JavaScript/Reference/Global_Objects/String\$1'\n];\njush.urls.js_doc = ['https://code.google.com/p/jsdoc-toolkit/wiki/Tag\$key',\n\t'\$1', 'Param', 'Augments', '\$1'\n];\n\njush.links.js_write = { 'document': /^(write|writeln)\$/ };\njush.links.js_http = { 'method': /^(setRequestHeader|getResponseHeader)\$/ };\n\njush.links2.js = /(\\b)(String\\.fromCharCode|Date\\.(?:parse|UTC)|Math\\.(?:E|LN2|LN10|LOG2E|LOG10E|PI|SQRT1_2|SQRT2|abs|acos|asin|atan|atan2|ceil|cos|exp|floor|log|max|min|pow|random|round|sin|sqrt|tan)|Array|Boolean|Date|Error|Function|JavaArray|JavaClass|JavaObject|JavaPackage|Math|Number|Object|Packages|RegExp|String|Infinity|JSON|NaN|undefined|Error|EvalError|RangeError|ReferenceError|SyntaxError|TypeError|URIError|decodeURI|decodeURIComponent|encodeURI|encodeURIComponent|eval|isFinite|isNaN|parseFloat|parseInt|(break|continue|for|function|return|switch|throw|var|while|with)|(do)|(if|else)|(try|catch|finally)|(delete|in|instanceof|new|this|typeof|void)|(alinkColor|anchors|applets|bgColor|body|characterSet|compatMode|contentType|cookie|defaultView|designMode|doctype|documentElement|domain|embeds|fgColor|forms|height|images|implementation|lastModified|linkColor|links|plugins|popupNode|referrer|styleSheets|title|tooltipNode|URL|vlinkColor|width|clear|createAttribute|createDocumentFragment|createElement|createElementNS|createEvent|createNSResolver|createRange|createTextNode|createTreeWalker|evaluate|execCommand|getElementById|getElementsByName|importNode|loadOverlay|queryCommandEnabled|queryCommandIndeterm|queryCommandState|queryCommandValue|write|writeln)|(attributes|childNodes|className|clientHeight|clientLeft|clientTop|clientWidth|dir|firstChild|id|innerHTML|lang|lastChild|localName|name|namespaceURI|nextSibling|nodeName|nodeType|nodeValue|offsetHeight|offsetLeft|offsetParent|offsetTop|offsetWidth|ownerDocument|parentNode|prefix|previousSibling|scrollHeight|scrollLeft|scrollTop|scrollWidth|style|tabIndex|tagName|textContent|addEventListener|appendChild|blur|click|cloneNode|dispatchEvent|focus|getAttribute|getAttributeNS|getAttributeNode|getAttributeNodeNS|getElementsByTagName|getElementsByTagNameNS|hasAttribute|hasAttributeNS|hasAttributes|hasChildNodes|insertBefore|item|normalize|removeAttribute|removeAttributeNS|removeAttributeNode|removeChild|removeEventListener|replaceChild|scrollIntoView|setAttribute|setAttributeNS|setAttributeNode|setAttributeNodeNS|supports|onblur|onchange|onclick|ondblclick|onfocus|onkeydown|onkeypress|onkeyup|onmousedown|onmousemove|onmouseout|onmouseover|onmouseup|onresize)|(altKey|bubbles|button|cancelBubble|cancelable|clientX|clientY|ctrlKey|currentTarget|detail|eventPhase|explicitOriginalTarget|isChar|layerX|layerY|metaKey|originalTarget|pageX|pageY|relatedTarget|screenX|screenY|shiftKey|target|timeStamp|type|view|which|initEvent|initKeyEvent|initMouseEvent|initUIEvent|stopPropagation|preventDefault)|(elements|name|acceptCharset|action|enctype|encoding|method|submit|reset)|(caption|tHead|tFoot|rows|tBodies|align|bgColor|border|cellPadding|cellSpacing|frame|rules|summary|width|createTHead|deleteTHead|createTFoot|deleteTFoot|createCaption|deleteCaption|insertRow|deleteRow)|(content|closed|controllers|crypto|defaultStatus|directories|document|frameElement|frames|history|innerHeight|innerWidth|location|locationbar|menubar|name|navigator|opener|outerHeight|outerWidth|pageXOffset|pageYOffset|parent|personalbar|pkcs11|screen|availTop|availLeft|availHeight|availWidth|colorDepth|height|left|pixelDepth|top|width|scrollbars|scrollMaxX|scrollMaxY|scrollX|scrollY|self|sidebar|status|statusbar|toolbar|window|alert|atob|back|btoa|captureEvents|clearInterval|clearTimeout|close|confirm|dump|escape|find|forward|getAttention|getComputedStyle|getSelection|home|moveBy|moveTo|open|openDialog|print|prompt|releaseEvents|resizeBy|resizeTo|scroll|scrollBy|scrollByLines|scrollByPages|scrollTo|setInterval|setTimeout|sizeToContent|stop|unescape|updateCommands|onabort|onclose|ondragdrop|onerror|onload|onpaint|onreset|onscroll|onselect|onsubmit|onunload)|(XMLHttpRequest)|(length))\\b|(\\.(?:pop|push|reverse|shift|sort|splice|unshift|concat|join|slice)|(\\.(?:getDate|getDay|getFullYear|getHours|getMilliseconds|getMinutes|getMonth|getSeconds|getTime|getTimezoneOffset|getUTCDate|getUTCDay|getUTCFullYear|getUTCHours|getUTCMilliseconds|getUTCMinutes|getUTCMonth|getUTCSeconds|setDate|setFullYear|setHours|setMilliseconds|setMinutes|setMonth|setSeconds|setTime|setUTCDate|setUTCFullYear|setUTCHours|setUTCMilliseconds|setUTCMinutes|setUTCMonth|setUTCSeconds|toDateString|toLocaleDateString|toLocaleTimeString|toTimeString|toUTCString))|(\\.(?:apply|call))|(\\.(?:toExponential|toFixed|toPrecision))|(\\.(?:exec|test))|(\\.(?:charAt|charCodeAt|concat|indexOf|lastIndexOf|localeCompare|match|replace|search|slice|split|substr|substring|toLocaleLowerCase|toLocaleUpperCase|toLowerCase|toUpperCase)))(\\s*\\(|\$)/g; // collisions: bgColor, height, width, length, name\njush.links2.js_doc = /(^[ \\t]*|\\n\\s*\\*\\s*|(?={))(@(?:augments|author|borrows|class|constant|constructor|constructs|default|deprecated|description|event|example|field|fileOverview|function|ignore|inner|lends|memberOf|name|namespace|param|private|property|public|requires|returns|see|since|static|throws|type|version)|(@argument)|(@extends)|(\\{@link))(\\b)/g;\njush.tr.sql = { one: /-- |#|--(?=\\n|\$)/, com_code: /\\/\\*![0-9]*|\\*\\//, com: /\\/\\*/, sql_sqlset: /(\\s*)(SET)(\\s+|\$)(?!NAMES\\b|CHARACTER\\b|PASSWORD\\b|(?:GLOBAL\\s+|SESSION\\s+)?TRANSACTION\\b|@[^@]|NEW\\.|OLD\\.)/i, sql_code: /()/ };\njush.tr.sql_code = { sql_apo: /'/, sql_quo: /\"/, bac: /`/, one: /-- |#|--(?=\\n|\$)/, com_code: /\\/\\*![0-9]*|\\*\\//, com: /\\/\\*/, sql_var: /\\B@/, num: jush.num, _1: /;|\\b(THEN|ELSE|LOOP|REPEAT|DO)\\b/i };\njush.tr.sql_sqlset = { one: /-- |#|--(?=\\n|\$)/, com: /\\/\\*/, sqlset_val: /=/, _1: /;|\$/ };\njush.tr.sqlset_val = { sql_apo: /'/, sql_quo: /\"/, bac: /`/, one: /-- |#|--(?=\\n|\$)/, com: /\\/\\*/, _1: /,/, _2: /;|\$/, num: jush.num }; //! comma can be inside function call\njush.tr.sqlset = { _0: /\$/ }; //! jump from SHOW VARIABLES LIKE ''\njush.tr.sqlstatus = { _0: /\$/ }; //! jump from SHOW STATUS LIKE ''\njush.tr.com_code = { _1: /()/ };\n\njush.urls.sql_sqlset = 'https://dev.mysql.com/doc/mysql/en/\$key';\njush.urls.sql = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'alter-event.html', 'alter-table.html', 'alter-view.html', 'analyze-table.html', 'create-event.html', 'create-function.html', 'create-procedure.html', 'create-index.html', 'create-table.html', 'create-trigger.html', 'create-view.html', 'drop-index.html', 'drop-table.html', 'begin-end.html', 'optimize-table.html', 'repair-table.html', 'set-transaction.html', 'show-columns.html', 'show-engines.html', 'show-index.html', 'show-processlist.html', 'show-status.html', 'show-tables.html', 'show-variables.html',\n\t'\$1.html', '\$1-statement.html', 'if-statement.html', 'repeat-statement.html', 'truncate-table.html', 'commit.html', 'savepoints.html', 'lock-tables.html', 'charset-connection.html', 'insert-on-duplicate.html', 'fulltext-search.html', 'example-auto-increment.html',\n\t'comparison-operators.html#operator_\$1', 'comparison-operators.html#function_\$1', 'any-in-some-subqueries.html', 'all-subqueries.html', 'exists-and-not-exists-subqueries.html', 'group-by-modifiers.html', 'string-functions.html#operator_\$1', 'string-comparison-functions.html#operator_\$1', 'regexp.html#operator_\$1', 'regexp.html#operator_regexp', 'logical-operators.html#operator_\$1', 'control-flow-functions.html#operator_\$1', 'arithmetic-functions.html#operator_\$1', 'cast-functions.html#operator_\$1', 'date-and-time-functions.html#function_\$1', 'date-and-time-functions.html#function_date-add',\n\t'', // keywords without link\n\t'numeric-type-syntax.html', 'date-and-time-type-syntax.html', 'string-type-syntax.html', 'mysql-spatial-datatypes.html',\n\t'mathematical-functions.html#function_\$1', 'information-functions.html#function_\$1',\n\t'\$1-storage-engine.html', 'merge-storage-engine.html',\n\t'partitioning-range.html', 'partitioning-list.html', 'partitioning-columns.html', 'partitioning-hash.html', 'partitioning-linear-hash.html', 'partitioning-key.html',\n\t'comparison-operators.html#function_\$1', 'control-flow-functions.html#function_\$1', 'string-functions.html#function_\$1', 'string-comparison-functions.html#function_\$1', 'mathematical-functions.html#function_\$1', 'date-and-time-functions.html#function_\$1', 'cast-functions.html#function_\$1', 'xml-functions.html#function_\$1', 'bit-functions.html#function_\$1', 'encryption-functions.html#function_\$1', 'information-functions.html#function_\$1', 'miscellaneous-functions.html#function_\$1', 'group-by-functions.html#function_\$1',\n\t'functions-to-convert-geometries-between-formats.html#function_asbinary',\n\t'functions-to-convert-geometries-between-formats.html#function_astext',\n\t'functions-for-testing-spatial-relations-between-geometric-objects.html#function_\$1',\n\t'functions-that-create-new-geometries-from-existing-ones.html#function_\$1',\n\t'geometry-property-functions.html#function_\$1',\n\t'gis-wkt-functions.html#function_st-\$1',\n\t'row-subqueries.html',\n\t'fulltext-search.html#function_match'\n];\njush.urls.sqlset = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'innodb-parameters.html#sysvar_\$1',\n\t'mysql-cluster-program-options-mysqld.html#option_mysqld_\$1', 'mysql-cluster-replication-conflict-resolution.html#option_mysqld_\$1', 'mysql-cluster-replication-schema.html', 'mysql-cluster-replication-starting.html', 'mysql-cluster-system-variables.html#sysvar_\$1',\n\t'replication-options-binary-log.html#option_mysqld_\$1', 'replication-options-binary-log.html#sysvar_\$1', 'replication-options-master.html#sysvar_\$1', 'replication-options-slave.html#option_mysqld_log-slave-updates', 'replication-options-slave.html#option_mysqld_\$1', 'replication-options-slave.html#sysvar_\$1', 'replication-options.html#option_mysqld_\$1',\n\t'server-options.html#option_mysqld_big-tables', 'server-options.html#option_mysqld_\$1',\n\t'server-system-variables.html#sysvar_\$1', // previously server-session-variables\n\t'server-system-variables.html#sysvar_low_priority_updates', 'server-system-variables.html#sysvar_max_join_size', 'server-system-variables.html#sysvar_\$1',\n\t'ssl-options.html#option_general_\$1'\n];\njush.urls.sqlstatus = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'server-status-variables.html#statvar_Com_xxx',\n\t'server-status-variables.html#statvar_\$1'\n];\n\njush.links.sql_sqlset = { 'set-statement.html': /.+/ };\n\njush.links2.sql = /(\\b)(ALTER(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+EVENT|(ALTER(?:\\s+ONLINE|\\s+OFFLINE)?(?:\\s+IGNORE)?\\s+TABLE)|(ALTER(?:\\s+ALGORITHM\\s*=\\s*(?:UNDEFINED|MERGE|TEMPTABLE))?(?:\\s+DEFINER\\s*=\\s*\\S+)?(?:\\s+SQL\\s+SECURITY\\s+(?:DEFINER|INVOKER))?\\s+VIEW)|(ANALYZE(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+EVENT)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+FUNCTION)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+PROCEDURE)|(CREATE(?:\\s+ONLINE|\\s+OFFLINE)?(?:\\s+UNIQUE|\\s+FULLTEXT|\\s+SPATIAL)?\\s+INDEX)|(CREATE(?:\\s+TEMPORARY)?\\s+TABLE)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+TRIGGER)|(CREATE(?:\\s+OR\\s+REPLACE)?(?:\\s+ALGORITHM\\s*=\\s*(?:UNDEFINED|MERGE|TEMPTABLE))?(?:\\s+DEFINER\\s*=\\s*\\S+)?(?:\\s+SQL\\s+SECURITY\\s+(?:DEFINER|INVOKER))?\\s+VIEW)|(DROP(?:\\s+ONLINE|\\s+OFFLINE)?\\s+INDEX)|(DROP(?:\\s+TEMPORARY)?\\s+TABLE)|(END)|(OPTIMIZE(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(REPAIR(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(SET(?:\\s+GLOBAL|\\s+SESSION)?\\s+TRANSACTION\\s+ISOLATION\\s+LEVEL)|(SHOW(?:\\s+FULL)?\\s+COLUMNS)|(SHOW(?:\\s+STORAGE)?\\s+ENGINES)|(SHOW\\s+(?:INDEX|INDEXES|KEYS))|(SHOW(?:\\s+FULL)?\\s+PROCESSLIST)|(SHOW(?:\\s+GLOBAL|\\s+SESSION)?\\s+STATUS)|(SHOW(?:\\s+FULL)?\\s+TABLES)|(SHOW(?:\\s+GLOBAL|\\s+SESSION)?\\s+VARIABLES)|(ALTER\\s+(?:DATABASE|SCHEMA)|ALTER\\s+LOGFILE\\s+GROUP|ALTER\\s+SERVER|ALTER\\s+TABLESPACE|BACKUP\\s+TABLE|CACHE\\s+INDEX|CALL|CHANGE\\s+MASTER\\s+TO|CHECK\\s+TABLE|CHECKSUM\\s+TABLE|CREATE\\s+(?:DATABASE|SCHEMA)|CREATE\\s+LOGFILE\\s+GROUP|CREATE\\s+SERVER|CREATE\\s+TABLESPACE|CREATE\\s+USER|DELETE|DESCRIBE|DO|DROP\\s+(?:DATABASE|SCHEMA)|DROP\\s+EVENT|DROP\\s+FUNCTION|DROP\\s+PROCEDURE|DROP\\s+LOGFILE\\s+GROUP|DROP\\s+SERVER|DROP\\s+TABLESPACE|DROP\\s+TRIGGER|DROP\\s+USER|DROP\\s+VIEW|EXPLAIN|FLUSH|GRANT|HANDLER|HELP|INSERT|INSTALL\\s+PLUGIN|JOIN|KILL|LOAD\\s+DATA\\s+FROM\\s+MASTER|LOAD\\s+DATA|LOAD\\s+INDEX|LOAD\\s+XML|PURGE\\s+MASTER\\s+LOGS|RENAME\\s+(?:DATABASE|SCHEMA)|RENAME\\s+TABLE|RENAME\\s+USER|REPLACE|RESET\\s+MASTER|RESET\\s+SLAVE|RESIGNAL|RESTORE\\s+TABLE|REVOKE|SELECT|SET\\s+PASSWORD|SHOW\\s+AUTHORS|SHOW\\s+BINARY\\s+LOGS|SHOW\\s+BINLOG\\s+EVENTS|SHOW\\s+CHARACTER\\s+SET|SHOW\\s+COLLATION|SHOW\\s+CONTRIBUTORS|SHOW\\s+CREATE\\s+(?:DATABASE|SCHEMA)|SHOW\\s+CREATE\\s+TABLE|SHOW\\s+CREATE\\s+VIEW|SHOW\\s+(?:DATABASE|SCHEMA)S|SHOW\\s+ENGINE|SHOW\\s+ERRORS|SHOW\\s+GRANTS|SHOW\\s+MASTER\\s+STATUS|SHOW\\s+OPEN\\s+TABLES|SHOW\\s+PLUGINS|SHOW\\s+PRIVILEGES|SHOW\\s+SCHEDULER\\s+STATUS|SHOW\\s+SLAVE\\s+HOSTS|SHOW\\s+SLAVE\\s+STATUS|SHOW\\s+TABLE\\s+STATUS|SHOW\\s+TRIGGERS|SHOW\\s+WARNINGS|SHOW|SIGNAL|START\\s+SLAVE|STOP\\s+SLAVE|UNINSTALL\\s+PLUGIN|UNION|UPDATE|USE)|(LOOP|LEAVE|ITERATE|WHILE)|(IF|ELSEIF)|(REPEAT|UNTIL)|(TRUNCATE(?:\\s+TABLE)?)|(START\\s+TRANSACTION|BEGIN|COMMIT|ROLLBACK)|(SAVEPOINT|ROLLBACK\\s+TO\\s+SAVEPOINT)|((?:UN)?LOCK\\s+TABLES?)|(SET\\s+NAMES|SET\\s+CHARACTER\\s+SET)|(ON\\s+DUPLICATE\\s+KEY\\s+UPDATE)|(IN\\s+BOOLEAN\\s+MODE|IN\\s+NATURAL\\s+LANGUAGE\\s+MODE|WITH\\s+QUERY\\s+EXPANSION)|(AUTO_INCREMENT)|(IS|IS\\s+NULL)|(BETWEEN|NOT\\s+BETWEEN|IN|NOT\\s+IN)|(ANY|SOME)|(ALL)|(EXISTS|NOT\\s+EXISTS)|(WITH\\s+ROLLUP)|(SOUNDS\\s+LIKE)|(LIKE|NOT\\s+LIKE)|(NOT\\s+REGEXP|REGEXP)|(RLIKE)|(NOT|AND|OR|XOR)|(CASE)|(DIV)|(BINARY)|(CURRENT_DATE|CURRENT_TIME|CURRENT_TIMESTAMP|LOCALTIME|LOCALTIMESTAMP|UTC_DATE|UTC_TIME|UTC_TIMESTAMP)|(INTERVAL)|(ACCESSIBLE|ADD|ALTER|ANALYZE|AS|ASC|ASENSITIVE|BEFORE|BOTH|BY|CASCADE|CHANGE|CHARACTER|CHECK|CLOSE|COLLATE|COLUMN|CONDITION|CONSTRAINT|CONTINUE|CONVERT|CREATE|CROSS|CURSOR|DATABASE|DATABASES|DAY_HOUR|DAY_MICROSECOND|DAY_MINUTE|DAY_SECOND|DECLARE|DEFAULT|DELAYED|DESC|DETERMINISTIC|DISTINCT|DISTINCTROW|DROP|DUAL|EACH|ELSE|ENCLOSED|ESCAPED|EXIT|FALSE|FETCH|FLOAT4|FLOAT8|FOR|FORCE|FOREIGN|FROM|FULLTEXT|GROUP|HAVING|HIGH_PRIORITY|HOUR_MICROSECOND|HOUR_MINUTE|HOUR_SECOND|IGNORE|INDEX|INFILE|INNER|INOUT|INSENSITIVE|INT1|INT2|INT3|INT4|INT8|INTO|KEY|KEYS|LEADING|LEFT|LIMIT|LINEAR|LINES|LOAD|LOCK|LONG|LOW_PRIORITY|MASTER_SSL_VERIFY_SERVER_CERT|MATCH|MIDDLEINT|MINUTE_MICROSECOND|MINUTE_SECOND|MODIFIES|NATURAL|NO_WRITE_TO_BINLOG|NULL|OFFSET|ON|OPEN|OPTIMIZE|OPTION|OPTIONALLY|ORDER|OUT|OUTER|OUTFILE|PRECISION|PRIMARY|PROCEDURE|PURGE|RANGE|READ|READS|READ_WRITE|REFERENCES|RELEASE|RENAME|REQUIRE|RESTRICT|RETURN|RIGHT|SCHEMA|SCHEMAS|SECOND_MICROSECOND|SENSITIVE|SEPARATOR|SPATIAL|SPECIFIC|SQL|SQLEXCEPTION|SQLSTATE|SQLWARNING|SQL_BIG_RESULT|SQL_CALC_FOUND_ROWS|SQL_SMALL_RESULT|SSL|STARTING|STRAIGHT_JOIN|TABLE|TERMINATED|THEN|TO|TRAILING|TRIGGER|TRUE|UNDO|UNIQUE|UNLOCK|UNSIGNED|USAGE|USING|VALUES|VARCHARACTER|VARYING|WHEN|WHERE|WITH|WRITE|XOR|YEAR_MONTH|ZEROFILL))\\b(?!\\()|\\b(bit|tinyint|bool|boolean|smallint|mediumint|int|integer|bigint|float|double\\s+precision|double|real|decimal|dec|numeric|fixed|(date|datetime|timestamp|time|year)|(char|varchar|binary|varbinary|tinyblob|tinytext|blob|text|mediumblob|mediumtext|longblob|longtext|enum|set)|(geometry|point|linestring|polygon|multipoint|multilinestring|multipolygon|geometrycollection)|(mod)|(CURRENT_USER)|(InnoDB|MyISAM|MEMORY|CSV|ARCHIVE|BLACKHOLE|MERGE|FEDERATED)|(MRG_MyISAM)|(PARTITION\\s+BY\\s+RANGE)|(PARTITION\\s+BY\\s+LIST)|(PARTITION\\s+BY\\s+COLUMNS)|(PARTITION\\s+BY\\s+HASH)|(PARTITION\\s+BY\\s+LINEAR\\s+HASH)|(PARTITION\\s+BY(?:\\s+LINEAR)?\\s+KEY))\\b|\\b(coalesce|greatest|isnull|interval|least|(if|ifnull|nullif)|(ascii|bin|bit_length|char|char_length|character_length|concat|concat_ws|conv|elt|export_set|field|find_in_set|format|hex|insert|instr|lcase|left|length|load_file|locate|lower|lpad|ltrim|make_set|mid|oct|octet_length|ord|position|quote|repeat|replace|reverse|right|rpad|rtrim|soundex|sounds_like|space|substr|substring|substring_index|trim|ucase|unhex|upper)|(strcmp)|(abs|acos|asin|atan|atan2|ceil|ceiling|cos|cot|crc32|degrees|exp|floor|ln|log|log2|log10|pi|pow|power|radians|rand|round|sign|sin|sqrt|tan|truncate)|(adddate|addtime|convert_tz|curdate|curtime|date|datediff|date_add|date_format|date_sub|day|dayname|dayofmonth|dayofweek|dayofyear|extract|from_days|from_unixtime|get_format|hour|last_day|makedate|maketime|microsecond|minute|month|monthname|now|period_add|period_diff|quarter|second|sec_to_time|str_to_date|subdate|subtime|sysdate|time|timediff|timestamp|timestampadd|timestampdiff|time_format|time_to_sec|to_days|to_seconds|unix_timestamp|week|weekday|weekofyear|year|yearweek)|(cast|convert)|(extractvalue|updatexml)|(bit_count)|(aes_encrypt|aes_decrypt|compress|decode|encode|des_decrypt|des_encrypt|encrypt|md5|old_password|password|sha|sha1|uncompress|uncompressed_length)|(benchmark|charset|coercibility|collation|connection_id|database|found_rows|last_insert_id|row_count|schema|session_user|system_user|user|version)|(default|get_lock|inet_aton|inet_ntoa|is_free_lock|is_used_lock|master_pos_wait|name_const|release_lock|sleep|uuid|uuid_short|values)|(avg|bit_and|bit_or|bit_xor|count|count_distinct|group_concat|min|max|std|stddev|stddev_pop|stddev_samp|sum|var_pop|var_samp|variance)|(asbinary|aswkb)|(astext|aswkt)|(mbrcontains|mbrdisjoint|mbrequal|mbrintersects|mbroverlaps|mbrtouches|mbrwithin|contains|crosses|disjoint|equals|intersects|overlaps|touches|within)|(buffer|convexhull|difference|intersection|symdifference)|(dimension|envelope|geometrytype|srid|boundary|isempty|issimple|x|y|endpoint|glength|numpoints|pointn|startpoint|isring|isclosed|area|exteriorring|interiorringn|numinteriorrings|centroid|geometryn|numgeometries)|(geomcollfromtext|geomfromtext|linefromtext|mlinefromtext|mpointfromtext|mpolyfromtext|pointfromtext|polyfromtext|bdmpolyfromtext|bdpolyfromtext|geomcollfromwkb|geomfromwkb|linefromwkb|mlinefromwkb|mpointfromwkb|mpolyfromwkb|pointfromwkb|polyfromwkb|bdmpolyfromwkb|bdpolyfromwkb|geometrycollection|linestring|multilinestring|multipoint|multipolygon|point|polygon)|(row)|(match|against))(\\s*\\(|\$)/gi; // collisions: char, set, union(), allow parenthesis - IN, ANY, ALL, SOME, NOT, AND, OR, XOR\njush.links2.sqlset = /(\\b)(ignore_builtin_innodb|innodb_adaptive_hash_index|innodb_additional_mem_pool_size|innodb_autoextend_increment|innodb_autoinc_lock_mode|innodb_buffer_pool_awe_mem_mb|innodb_buffer_pool_size|innodb_commit_concurrency|innodb_concurrency_tickets|innodb_data_file_path|innodb_data_home_dir|innodb_doublewrite|innodb_fast_shutdown|innodb_file_io_threads|innodb_file_per_table|innodb_flush_log_at_trx_commit|innodb_flush_method|innodb_force_recovery|innodb_checksums|innodb_lock_wait_timeout|innodb_locks_unsafe_for_binlog|innodb_log_arch_dir|innodb_log_archive|innodb_log_buffer_size|innodb_log_file_size|innodb_log_files_in_group|innodb_log_group_home_dir|innodb_max_dirty_pages_pct|innodb_max_purge_lag|innodb_mirrored_log_groups|innodb_open_files|innodb_rollback_on_timeout|innodb_stats_on_metadata|innodb_support_xa|innodb_sync_spin_loops|innodb_table_locks|innodb_thread_concurrency|innodb_thread_sleep_delay|innodb_use_legacy_cardinality_algorithm|(ndb[-_]batch[-_]size)|(ndb[-_]log[-_]update[-_]as[-_]write|ndb_log_updated_only)|(ndb_log_orig)|(slave[-_]allow[-_]batching)|(have_ndbcluster|multi_range_count|ndb_autoincrement_prefetch_sz|ndb_cache_check_time|ndb_extra_logging|ndb_force_send|ndb_use_copying_alter_table|ndb_use_exact_count|ndb_wait_connected)|(log[-_]bin[-_]trust[-_]function[-_]creators|log[-_]bin)|(binlog_cache_size|max_binlog_cache_size|max_binlog_size|sync_binlog)|(auto_increment_increment|auto_increment_offset)|(ndb_log_empty_epochs)|(log[-_]slave[-_]updates|report[-_]host|report[-_]password|report[-_]port|report[-_]user|slave[-_]net[-_]timeout|slave[-_]skip[-_]errors)|(init_slave|rpl_recovery_rank|slave_compressed_protocol|slave_exec_mode|slave_transaction_retries|sql_slave_skip_counter)|(master[-_]bind|slave[-_]load[-_]tmpdir|server[-_]id)|(sql_big_tables)|(basedir|big[-_]tables|binlog[-_]format|collation[-_]server|datadir|debug|delay[-_]key[-_]write|engine[-_]condition[-_]pushdown|event[-_]scheduler|general[-_]log|character[-_]set[-_]filesystem|character[-_]set[-_]server|character[-_]sets[-_]dir|init[-_]file|language|large[-_]pages|log[-_]error|log[-_]output|log[-_]queries[-_]not[-_]using[-_]indexes|log[-_]slow[-_]queries|log[-_]warnings|log|low[-_]priority[-_]updates|memlock|min[-_]examined[-_]row[-_]limit|old[-_]passwords|open[-_]files[-_]limit|pid[-_]file|port|safe[-_]show[-_]database|secure[-_]auth|secure[-_]file[-_]priv|skip[-_]external[-_]locking|skip[-_]networking|skip[-_]show[-_]database|slow[-_]query[-_]log|socket|sql[-_]mode|tmpdir|version)|(autocommit|error_count|foreign_key_checks|identity|insert_id|last_insert_id|profiling|profiling_history_size|rand_seed1|rand_seed2|sql_auto_is_null|sql_big_selects|sql_buffer_result|sql_log_bin|sql_log_off|sql_log_update|sql_notes|sql_quote_show_create|sql_safe_updates|sql_warnings|timestamp|unique_checks|warning_count)|(sql_low_priority_updates)|(sql_max_join_size)|(automatic_sp_privileges|back_log|bulk_insert_buffer_size|collation_connection|collation_database|completion_type|concurrent_insert|connect_timeout|date_format|datetime_format|default_week_format|delayed_insert_limit|delayed_insert_timeout|delayed_queue_size|div_precision_increment|expire_logs_days|flush|flush_time|ft_boolean_syntax|ft_max_word_len|ft_min_word_len|ft_query_expansion_limit|ft_stopword_file|general_log_file|group_concat_max_len|have_archive|have_blackhole_engine|have_compress|have_crypt|have_csv|have_dynamic_loading|have_example_engine|have_federated_engine|have_geometry|have_innodb|have_isam|have_merge_engine|have_openssl|have_partitioning|have_query_cache|have_raid|have_row_based_replication|have_rtree_keys|have_ssl|have_symlink|hostname|character_set_client|character_set_connection|character_set_database|character_set_results|character_set_system|init_connect|interactive_timeout|join_buffer_size|keep_files_on_create|key_buffer_size|key_cache_age_threshold|key_cache_block_size|key_cache_division_limit|large_page_size|lc_time_names|license|local_infile|locked_in_memory|log_bin|long_query_time|lower_case_file_system|lower_case_table_names|max_allowed_packet|max_connect_errors|max_connections|max_delayed_threads|max_error_count|max_heap_table_size|max_insert_delayed_threads|max_join_size|max_length_for_sort_data|max_prepared_stmt_count|max_relay_log_size|max_seeks_for_key|max_sort_length|max_sp_recursion_depth|max_tmp_tables|max_user_connections|max_write_lock_count|myisam_data_pointer_size|myisam_max_sort_file_size|myisam_recover_options|myisam_repair_threads|myisam_sort_buffer_size|myisam_stats_method|myisam_use_mmap|named_pipe|net_buffer_length|net_read_timeout|net_retry_count|net_write_timeout|new|old|optimizer_prune_level|optimizer_search_depth|optimizer_switch|plugin_dir|preload_buffer_size|prepared_stmt_count|protocol_version|pseudo_thread_id|query_alloc_block_size|query_cache_limit|query_cache_min_res_unit|query_cache_size|query_cache_type|query_cache_wlock_invalidate|query_prealloc_size|range_alloc_block_size|read_buffer_size|read_only|read_rnd_buffer_size|relay_log_purge|relay_log_space_limit|shared_memory|shared_memory_base_name|slow_launch_time|slow_query_log_file|sort_buffer_size|sql_select_limit|storage_engine|sync_frm|system_time_zone|table_cache|table_definition_cache|table_lock_wait_timeout|table_open_cache|table_type|thread_cache_size|thread_concurrency|thread_handling|thread_stack|time_format|time_zone|timed_mutexes|tmp_table_size|transaction_alloc_block_size|transaction_prealloc_size|tx_isolation|updatable_views_with_limit|version_comment|version_compile_machine|version_compile_os|wait_timeout)|(ssl[-_]ca|ssl[-_]capath|ssl[-_]cert|ssl[-_]cipher|ssl[-_]key))((?!-)\\b)/gi;\njush.links2.sqlstatus = /()(Com_.+|(.+))()/gi;\n";
```

### ⚫ XSS — `adminer.php:1479` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1479 +1479 @@
+	// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 	echo "/** JUSH - JavaScript Syntax Highlighter\n* @link https://jush.sourceforge.io/\n* @author Jakub Vrana, https://www.vrana.cz\n* @copyright 2007 Jakub Vrana\n* @license https://www.apache.org/licenses/LICENSE-2.0 Apache License, Version 2.0\n*/\n\n/* Limitations:\n<style> and <script> supposes CDATA or HTML comments\nunnecessary escaping (e.g. echo \"\\'\" or ='&quot;') is removed\n*/\n\nvar jush = {\n\tcreate_links: true, // string for extra <a> parameters, e.g. 'target=\"_blank\"'\n\ttimeout: 1000, // milliseconds\n\tcustom_links: { }, // { state: { url: regexp } }, for example { php : { 'doc/\$&.html': /\\b(getData|setData)\\b/g } }\n\tapi: { }, // { state: { function: description } }, for example { php: { array: 'Create an array' } }\n\n\tphp: /<\\?(?!xml)(?:php)?|<script\\s+language\\s*=\\s*(?:\"php\"|'php'|php)\\s*>/i, // asp_tags=0, short_open_tag=1\n\tnum: /(?:0x[0-9a-f]+)|(?:\\b[0-9]+\\.?[0-9]*|\\.[0-9]+)(?:e[+-]?[0-9]+)?/i,\n\n\tregexps: undefined,\n\tsubpatterns: { },\n\n\t/** Link stylesheet\n\t* @param string\n\t* @param [string]\n\t*/\n\tstyle: function (href, media) {\n\t\tvar link = document.createElement('link');\n\t\tlink.rel = 'stylesheet';\n\t\tif (media) {\n\t\t\tlink.media = media;\n\t\t}\n\t\tlink.href = href;\n\t\tdocument.getElementsByTagName('head')[0].appendChild(link);\n\t},\n\n\t/** Highlight text\n\t* @param string\n\t* @param string\n\t* @return string\n\t*/\n\thighlight: function (language, text) {\n\t\tthis.last_tag = '';\n\t\tthis.last_class = '';\n\t\treturn '<span class=\"jush\">' + this.highlight_states([ language ], text.replace(/\\r\\n?/g, '\\n'), !/^(htm|tag|xml|txt)\$/.test(language))[0] + '</span>';\n\t},\n\n\t/** Highlight html\n\t* @param string\n\t* @param string\n\t* @return string\n\t*/\n\thighlight_html: function (language, html) {\n\t\tvar original = html.replace(/<br(\\s+[^>]*)?>/gi, '\\n');\n\t\tvar highlighted = jush.highlight(language, jush.html_entity_decode(original.replace(/<[^>]*>/g, '')));\n\n\t\tvar inject = { };\n\t\tvar pos = 0;\n\t\tvar last_offset = 0;\n\t\toriginal.replace(/(&[^;]+;)|(?:<[^>]+>)+/g, function (str, entity, offset) {\n\t\t\tpos += (offset - last_offset) + (entity ? 1 : 0);\n\t\t\tif (!entity) {\n\t\t\t\tinject[pos] = str;\n\t\t\t}\n\t\t\tlast_offset = offset + str.length;\n\t\t});\n\n\t\tpos = 0;\n\t\thighlighted = highlighted.replace(/([^&<]*)(?:(&[^;]+;)|(?:<[^>]+>)+|\$)/g, function (str, text, entity) {\n\t\t\tfor (var i = text.length; i >= 0; i--) {\n\t\t\t\tif (inject[pos + i]) {\n\t\t\t\t\tstr = str.substr(0, i) + inject[pos + i] + str.substr(i);\n\t\t\t\t\tdelete inject[pos + i];\n\t\t\t\t}\n\t\t\t}\n\t\t\tpos += text.length + (entity ? 1 : 0);\n\t\t\treturn str;\n\t\t});\n\t\treturn highlighted;\n\t},\n\n\t/** Highlight text in tags\n\t* @param mixed tag name or array of HTMLElement\n\t* @param number number of spaces for tab, 0 for tab itself, defaults to 4\n\t*/\n\thighlight_tag: function (tag, tab_width) {\n\t\tvar pre = (typeof tag == 'string' ? document.getElementsByTagName(tag) : tag);\n\t\tvar tab = '';\n\t\tfor (var i = (tab_width !== undefined ? tab_width : 4); i--; ) {\n\t\t\ttab += ' ';\n\t\t}\n\t\tvar i = 0;\n\t\tvar highlight = function () {\n\t\t\tvar start = new Date();\n\t\t\twhile (i < pre.length) {\n\t\t\t\tvar match = /(^|\\s)(?:jush|language(?=-\\S))(\$|\\s|-(\\S+))/.exec(pre[i].className); // https://www.w3.org/TR/html5/text-level-semantics.html#the-code-element\n\t\t\t\tif (match) {\n\t\t\t\t\tvar language = match[3] ? match[3] : 'htm';\n\t\t\t\t\tpre[i].innerHTML = '<span class=\"jush\"><span class=\"jush-' + language + '\">' + jush.highlight_html(language, pre[i].innerHTML.replace(/\\t/g, tab.length ? tab : '\\t')) + '</span></span>'; // span - enable style for class=\"language-\"\n\t\t\t\t}\n\t\t\t\ti++;\n\t\t\t\tif (jush.timeout && window.setTimeout && (new Date() - start) > jush.timeout) {\n\t\t\t\t\twindow.setTimeout(highlight, 100);\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\t}\n\t\t};\n\t\thighlight();\n\t},\n\n\tlink_manual: function (language, text) {\n\t\tvar code = document.createElement('code');\n\t\tcode.innerHTML = this.highlight(language, text);\n\t\tvar as = code.getElementsByTagName('a');\n\t\tfor (var i = 0; i < as.length; i++) {\n\t\t\tif (as[i].href) {\n\t\t\t\treturn as[i].href;\n\t\t\t}\n\t\t}\n\t\treturn '';\n\t},\n\n\tcreate_link: function (link, s, attrs) {\n\t\treturn '<a'\n\t\t\t+ (this.create_links && link ? ' href=\"' + link + '\" class=\"jush-help\"' : '')\n\t\t\t+ (typeof this.create_links == 'string' ? ' ' + this.create_links.replace(/^\\s+/, '') : '')\n\t\t\t+ (attrs || '')\n\t\t\t+ '>' + s + '</a>'\n\t\t;\n\t},\n\n\tkeywords_links: function (state, s) {\n\t\tif (/^js(_write|_code)+\$/.test(state)) {\n\t\t\tstate = 'js';\n\t\t}\n\t\tif (/^(php_quo_var|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state)) {\n\t\t\tstate = 'php2';\n\t\t}\n\t\tif (state == 'sql_code') {\n\t\t\tstate = 'sql';\n\t\t}\n\t\tif (this.links2 && this.links2[state]) {\n\t\t\tvar url = this.urls[state];\n\t\t\tvar links2 = this.links2[state];\n\t\t\ts = s.replace(links2, function (str, match1) {\n\t\t\t\tfor (var i=arguments.length - 4; i > 1; i--) {\n\t\t\t\t\tif (arguments[i]) {\n\t\t\t\t\t\tvar link = (/^https?:/.test(url[i-1]) || !url[i-1] ? url[i-1] : url[0].replace(/\\\$key/g, url[i-1]));\n\t\t\t\t\t\tswitch (state) {\n\t\t\t\t\t\t\tcase 'php': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'php_new': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()).replace(/\\\\/g, '-'); break; // toLowerCase() - case sensitive after #\n\t\t\t\t\t\t\tcase 'phpini': link = link.replace(/\\\$1/g, (/^suhosin\\./.test(arguments[i])) ? arguments[i] : arguments[i].toLowerCase().replace(/_/g, '-')); break;\n\t\t\t\t\t\t\tcase 'php_doc': link = link.replace(/\\\$1/g, arguments[i].replace(/^\\W+/, '')); break;\n\t\t\t\t\t\t\tcase 'js_doc': link = link.replace(/\\\$1/g, arguments[i].replace(/^\\W*(.)/, function (match, p1) { return p1.toUpperCase(); })); break;\n\t\t\t\t\t\t\tcase 'http': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sql': link = link.replace(/\\\$1/g, arguments[i].replace(/\\b(ALTER|CREATE|DROP|RENAME|SHOW)\\s+SCHEMA\\b/, '\$1 DATABASE').toLowerCase().replace(/\\s+|_/g, '-')); break;\n\t\t\t\t\t\t\tcase 'sqlset': link = link.replace(/\\\$1/g, (links2.test(arguments[i].replace(/_/g, '-')) ? arguments[i].replace(/_/g, '-') : arguments[i]).toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sqlstatus': link = link.replace(/\\\$1/g, (/mariadb/.test(url[0]) ? arguments[i].toLowerCase() : arguments[i])); break;\n\t\t\t\t\t\t\tcase 'sqlite': link = link.replace(/\\\$1/g, arguments[i].toLowerCase().replace(/\\s+/g, '')); break;\n\t\t\t\t\t\t\tcase 'sqliteset': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sqlitestatus': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'pgsql': link = link.replace(/\\\$1/g, arguments[i].toLowerCase().replace(/\\s+/g, (i == 1 ? '-' : ''))); break;\n\t\t\t\t\t\t\tcase 'pgsqlset': link = link.replace(/\\\$1/g, arguments[i].replace(/_/g, '-').toUpperCase()); break;\n\t\t\t\t\t\t\tcase 'cnf': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'js': link = link.replace(/\\\$1/g, arguments[i].replace(/\\./g, '/')); break;\n\t\t\t\t\t\t\tdefault: link = link.replace(/\\\$1/g, arguments[i]).replace(/\\\\/g, '-');\n\t\t\t\t\t\t}\n\t\t\t\t\t\tvar title = '';\n\t\t\t\t\t\tif (jush.api[state]) {\n\t\t\t\t\t\t\ttitle = jush.api[state][(state == 'js' ? arguments[i] : arguments[i].toLowerCase())];\n\t\t\t\t\t\t}\n\t\t\t\t\t\treturn (match1 ? match1 : '') + jush.create_link(link, arguments[i], (title ? ' title=\"' + jush.htmlspecialchars_quo(title) + '\"' : '')) + (arguments[arguments.length - 3] ? arguments[arguments.length - 3] : '');\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t});\n\t\t}\n\t\tif (this.custom_links[state]) {\n\t\t\tif (Array.isArray(this.custom_links[state])) { // backwards compatibility\n\t\t\t\tvar url = this.custom_links[state][0];\n\t\t\t\tvar re = this.custom_links[state][1];\n\t\t\t\tthis.custom_links[state] = {};\n\t\t\t\tthis.custom_links[state][url] = re;\n\t\t\t}\n\t\t\tfor (var url in this.custom_links[state]) {\n\t\t\t\ts = s.replace(this.custom_links[state][url], function (str) {\n\t\t\t\t\tvar offset = arguments[arguments.length - 2];\n\t\t\t\t\tif (/<[^>]*\$/.test(s.substr(0, offset)) || /^[^<]*<\\/a>/.test(s.substr(offset))) {\n\t\t\t\t\t\treturn str; // don't create links inside tags\n\t\t\t\t\t}\n\t\t\t\t\treturn '<a href=\"' + jush.htmlspecialchars_quo(url.replace('\$&', encodeURIComponent(str))) + '\" class=\"jush-custom\">' + str + '</a>' // not create_link() - ignores create_links\n\t\t\t\t});\n\t\t\t}\n\t\t}\n\t\treturn s;\n\t},\n\n\tbuild_regexp: function (key, tr1) {\n\t\tvar re = [ ];\n\t\tsubpatterns = [ '' ];\n\t\tfor (var k in tr1) {\n\t\t\tvar in_bra = false;\n\t\t\tsubpatterns.push(k);\n\t\t\tvar s = tr1[k].source.replace(/\\\\.|\\((?!\\?)|\\[|]|([a-z])(?:-([a-z]))?/gi, function (str, match1, match2) {\n\t\t\t\t// count capturing subpatterns\n\t\t\t\tif (str == (in_bra ? ']' : '[')) {\n\t\t\t\t\tin_bra = !in_bra;\n\t\t\t\t}\n\t\t\t\tif (str == '(') {\n\t\t\t\t\tsubpatterns.push(k);\n\t\t\t\t}\n\t\t\t\tif (match1 && tr1[k].ignoreCase) {\n\t\t\t\t\tif (in_bra) {\n\t\t\t\t\t\treturn str.toLowerCase() + str.toUpperCase();\n\t\t\t\t\t}\n\t\t\t\t\treturn '[' + match1.toLowerCase() + match1.toUpperCase() + ']' + (match2 ? '-[' + match2.toLowerCase() + match2.toUpperCase() + ']' : '');\n\t\t\t\t}\n\t\t\t\treturn str;\n\t\t\t});\n\t\t\tre.push('(' + s + ')');\n\t\t}\n\t\tthis.subpatterns[key] = subpatterns;\n\t\tthis.regexps[key] = new RegExp(re.join('|'), 'g');\n\t},\n\n\thighlight_states: function (states, text, in_php, escape) {\n\t\tif (!this.regexps) {\n\t\t\tthis.regexps = { };\n\t\t\tfor (var key in this.tr) {\n\t\t\t\tthis.build_regexp(key, this.tr[key]);\n\t\t\t}\n\t\t} else {\n\t\t\tfor (var key in this.tr) {\n\t\t\t\tthis.regexps[key].lastIndex = 0;\n\t\t\t}\n\t\t}\n\t\tvar state = states[states.length - 1];\n\t\tif (!this.tr[state]) {\n\t\t\treturn [ this.htmlspecialchars(text), states ];\n\t\t}\n\t\tvar ret = [ ]; // return\n\t\tfor (var i=1; i < states.length; i++) {\n\t\t\tret.push('<span class=\"jush-' + states[i] + '\">');\n\t\t}\n\t\tvar match;\n\t\tvar child_states = [ ];\n\t\tvar s_states;\n\t\tvar start = 0;\n\t\twhile (start < text.length && (match = this.regexps[state].exec(text))) {\n\t\t\tif (states[0] != 'htm' && /^<\\/(script|style)>\$/i.test(match[0])) {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\tvar key, m = [ ];\n\t\t\tfor (var i = match.length; i--; ) {\n\t\t\t\tif (match[i] || !match[0].length) { // WScript returns empty string even for non matched subexpressions\n\t\t\t\t\tkey = this.subpatterns[state][i];\n\t\t\t\t\twhile (this.subpatterns[state][i - 1] == key) {\n\t\t\t\t\t\ti--;\n\t\t\t\t\t}\n\t\t\t\t\twhile (this.subpatterns[state][i] == key) {\n\t\t\t\t\t\tm.push(match[i]);\n\t\t\t\t\t\ti++;\n\t\t\t\t\t}\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\t}\n\t\t\tif (!key) {\n\t\t\t\treturn [ 'regexp not found', [ ] ];\n\t\t\t}\n\n\t\t\tif (in_php && key == 'php') {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\t//~ console.log(states + ' (' + key + '): ' + text.substring(start).replace(/\\n/g, '\\\\n'));\n\t\t\tvar out = (key.charAt(0) == '_');\n\t\t\tvar division = match.index + (key == 'php_halt2' ? match[0].length : 0);\n\t\t\tvar s = text.substring(start, division);\n\n\t\t\t// highlight children\n\t\t\tvar prev_state = states[states.length - 2];\n\t\t\tif (/^(att_quo|att_apo|att_val)\$/.test(state) && (/^(att_js|att_css|att_http)\$/.test(prev_state) || /^\\s*javascript:/i.test(s))) { // javascript: - easy but without own state //! should be checked only in %URI;\n\t\t\t\tchild_states.unshift(prev_state == 'att_css' ? 'css_pro' : (prev_state == 'att_http' ? 'http' : 'js'));\n\t\t\t\ts_states = this.highlight_states(child_states, this.html_entity_decode(s), true, (state == 'att_apo' ? this.htmlspecialchars_apo : (state == 'att_quo' ? this.htmlspecialchars_quo : this.htmlspecialchars_quo_apo)));\n\t\t\t} else if (state == 'css_js' || state == 'cnf_http' || state == 'cnf_phpini' || state == 'sql_sqlset' || state == 'sqlite_sqliteset' || state == 'pgsql_pgsqlset') {\n\t\t\t\tchild_states.unshift(state.replace(/^[^_]+_/, ''));\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'php_quo' || state == 'php_apo') && /^(php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_phpini|php_http|php_mail)\$/.test(prev_state)) {\n\t\t\t\tchild_states.unshift(prev_state.substr(4));\n\t\t\t\ts_states = this.highlight_states(child_states, this.stripslashes(s), true, (state == 'php_apo' ? this.addslashes_apo : this.addslashes_quo));\n\t\t\t} else if (key == 'php_halt2') {\n\t\t\t\tchild_states.unshift('htm');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'apo' || state == 'quo') && prev_state == 'js_write_code') {\n\t\t\t\tchild_states.unshift('htm');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'apo' || state == 'quo') && prev_state == 'js_http_code') {\n\t\t\t\tchild_states.unshift('http');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if (((state == 'php_quo' || state == 'php_apo') && prev_state == 'php_echo') || (state == 'php_eot2' && states[states.length - 3] == 'php_echo')) {\n\t\t\t\tvar i;\n\t\t\t\tfor (i=states.length; i--; ) {\n\t\t\t\t\tprev_state = states[i];\n\t\t\t\t\tif (prev_state.substring(0, 3) != 'php' && prev_state != 'att_quo' && prev_state != 'att_apo' && prev_state != 'att_val') {\n\t\t\t\t\t\tbreak;\n\t\t\t\t\t}\n\t\t\t\t\tprev_state = '';\n\t\t\t\t}\n\t\t\t\tvar f = (state == 'php_eot2' ? this.addslashes : (state == 'php_apo' ? this.addslashes_apo : this.addslashes_quo));\n\t\t\t\ts = this.stripslashes(s);\n\t\t\t\tif (/^(att_js|att_css|att_http)\$/.test(prev_state)) {\n\t\t\t\t\tvar g = (states[i+1] == 'att_quo' ? this.htmlspecialchars_quo : (states[i+1] == 'att_apo' ? this.htmlspecialchars_apo : this.htmlspecialchars_quo_apo));\n\t\t\t\t\tchild_states.unshift(prev_state == 'att_js' ? 'js' : prev_state.substr(4));\n\t\t\t\t\ts_states = this.highlight_states(child_states, this.html_entity_decode(s), true, function (string) { return f(g(string)); });\n\t\t\t\t} else if (prev_state && child_states) {\n\t\t\t\t\tchild_states.unshift(prev_state);\n\t\t\t\t\ts_states = this.highlight_states(child_states, s, true, f);\n\t\t\t\t} else {\n\t\t\t\t\ts = this.htmlspecialchars(s);\n\t\t\t\t\ts_states = [ (escape ? escape(s) : s), (!out || !/^(att_js|att_css|att_http|css_js|js_write_code|js_http_code|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state) ? child_states : [ ]) ];\n\t\t\t\t}\n\t\t\t} else {\n\t\t\t\ts = this.htmlspecialchars(s);\n\t\t\t\ts_states = [ (escape ? escape(s) : s), (!out || !/^(att_js|att_css|att_http|css_js|js_write_code|js_http_code|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state) ? child_states : [ ]) ]; // reset child states when leaving construct\n\t\t\t}\n\t\t\ts = s_states[0];\n\t\t\tchild_states = s_states[1];\n\t\t\ts = this.keywords_links(state, s);\n\t\t\tret.push(s);\n\n\t\t\ts = text.substring(division, match.index + match[0].length);\n\t\t\ts = (m.length < 3 ? (s ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(s) : s) + '</span>' : '') : (m[1] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[1]) : m[1]) + '</span>' : '') + this.htmlspecialchars(escape ? escape(m[2]) : m[2]) + (m[3] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[3]) : m[3]) + '</span>' : ''));\n\t\t\tif (!out) {\n\t\t\t\tif (this.links && this.links[key] && m[2]) {\n\t\t\t\t\tif (/^tag/.test(key)) {\n\t\t\t\t\t\tthis.last_tag = m[2].toLowerCase();\n\t\t\t\t\t}\n\t\t\t\t\tvar link = m[2].toLowerCase();\n\t\t\t\t\tvar k_link = '';\n\t\t\t\t\tfor (var k in this.links[key]) {\n\t\t\t\t\t\tvar m2 = this.links[key][k].exec(m[2]);\n\t\t\t\t\t\tif (m2) {\n\t\t\t\t\t\t\tif (m2[1]) {\n\t\t\t\t\t\t\t\tlink = m2[1].toLowerCase().replace(/\\\\/g, '-'); // \\ is PHP namespace;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t\tk_link = k;\n\t\t\t\t\t\t\tif (key != 'att') {\n\t\t\t\t\t\t\t\tbreak;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t\tif (key == 'php_met') {\n\t\t\t\t\t\tthis.last_class = (k_link && !/^(self|parent|static|dir)\$/i.test(link) ? link : '');\n\t\t\t\t\t}\n\t\t\t\t\tif (k_link) {\n\t\t\t\t\t\ts = (m[1] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[1]) : m[1]) + '</span>' : '');\n\t\t\t\t\t\ts += this.create_link(\n\t\t\t\t\t\t\t(/^https?:/.test(k_link) ? k_link : this.urls[key].replace(/\\\$key/, k_link))\n\t\t\t\t\t\t\t\t.replace(/\\\$val/, (/^https?:/.test(k_link) ? link.toLowerCase() : link))\n\t\t\t\t\t\t\t\t.replace(/\\\$tag/, this.last_tag),\n\t\t\t\t\t\t\tthis.htmlspecialchars(escape ? escape(m[2]) : m[2])); //! use jush.api\n\t\t\t\t\t\ts += (m[3] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[3]) : m[3]) + '</span>' : '');\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t\tret.push('<span class=\"jush-' + key + '\">', s);\n\t\t\t\tstates.push(key);\n\t\t\t\tif (state == 'php_eot') {\n\t\t\t\t\tthis.tr.php_eot2._2 = new RegExp('(\\n)(' + match[1] + ')(;?\\n)');\n\t\t\t\t\tthis.build_regexp('php_eot2', (match[2] == \"'\" ? { _2: this.tr.php_eot2._2 } : this.tr.php_eot2));\n\t\t\t\t} else if (state == 'pgsql_eot') {\n\t\t\t\t\tthis.tr.pgsql_eot2._2 = new RegExp('\\\\\$' + match[0].replace(/\\\$/, '\\\\\$'));\n\t\t\t\t\tthis.build_regexp('pgsql_eot2', this.tr.pgsql_eot2);\n\t\t\t\t}\n\t\t\t} else {\n\t\t\t\tif (state == 'php_met' && this.last_class) {\n\t\t\t\t\tvar title = (jush.api['php2'] ? jush.api['php2'][(this.last_class + '::' + s).toLowerCase()] : '');\n\t\t\t\t\ts = this.create_link(this.urls[state].replace(/\\\$key/, this.last_class) + '.' + s.toLowerCase(), s, (title ? ' title=\"' + this.htmlspecialchars_quo(title) + '\"' : ''));\n\t\t\t\t}\n\t\t\t\tret.push(s);\n\t\t\t\tfor (var i = Math.min(states.length, +key.substr(1)); i--; ) {\n\t\t\t\t\tret.push('</span>');\n\t\t\t\t\tstates.pop();\n\t\t\t\t}\n\t\t\t}\n\t\t\tstart = match.index + match[0].length;\n\t\t\tif (!states.length) { // out of states\n\t\t\t\tbreak;\n\t\t\t}\n\t\t\tstate = states[states.length - 1];\n\t\t\tthis.regexps[state].lastIndex = start;\n\t\t}\n\t\tret.push(this.keywords_links(state, this.htmlspecialchars(text.substring(start))));\n\t\tfor (var i=1; i < states.length; i++) {\n\t\t\tret.push('</span>');\n\t\t}\n\t\tstates.shift();\n\t\treturn [ ret.join(''), states ];\n\t},\n\n\t/** Replace <&> by HTML entities\n\t* @param string\n\t* @return string\n\t*/\n\thtmlspecialchars: function (string) {\n\t\treturn string.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');\n\t},\n\n\thtmlspecialchars_quo: function (string) {\n\t\treturn jush.htmlspecialchars(string).replace(/\"/g, '&quot;'); // jush - this.htmlspecialchars_quo is passed as reference\n\t},\n\n\thtmlspecialchars_apo: function (string) {\n\t\treturn jush.htmlspecialchars(string).replace(/'/g, '&#39;');\n\t},\n\n\thtmlspecialchars_quo_apo: function (string) {\n\t\treturn jush.htmlspecialchars_quo(string).replace(/'/g, '&#39;');\n\t},\n\n\t/** Decode HTML entities\n\t* @param string\n\t* @return string\n\t*/\n\thtml_entity_decode: function (string) {\n\t\treturn string.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '\"').replace(/&nbsp;/g, '\\u00A0').replace(/&#(?:([0-9]+)|x([0-9a-f]+));/gi, function (str, p1, p2) { //! named entities\n\t\t\treturn String.fromCharCode(p1 ? p1 : parseInt(p2, 16));\n\t\t}).replace(/&amp;/g, '&');\n\t},\n\n\t/** Add backslash before backslash\n\t* @param string\n\t* @return string\n\t*/\n\taddslashes: function (string) {\n\t\treturn string.replace(/\\\\/g, '\\\\\$&');\n\t},\n\n\taddslashes_apo: function (string) {\n\t\treturn string.replace(/[\\\\']/g, '\\\\\$&');\n\t},\n\n\taddslashes_quo: function (string) {\n\t\treturn string.replace(/[\\\\\"]/g, '\\\\\$&');\n\t},\n\n\t/** Remove backslash before \\\"'\n\t* @param string\n\t* @return string\n\t*/\n\tstripslashes: function (string) {\n\t\treturn string.replace(/\\\\([\\\\\"'])/g, '\$1');\n\t}\n};\n\n\n\njush.tr = { // transitions - key: go inside this state, _2: go outside 2 levels (number alone is put to the beginning in Chrome)\n\t// regular expressions matching empty string could be used only in the last key\n\tquo: { php: jush.php, esc: /\\\\/, _1: /\"/ },\n\tapo: { php: jush.php, esc: /\\\\/, _1: /'/ },\n\tcom: { php: jush.php, _1: /\\*\\// },\n\tcom_nest: { com_nest: /\\/\\*/, _1: /\\*\\// },\n\tphp: { _1: /\\?>/ }, // overwritten by jush-php.js\n\tesc: { _1: /./ }, //! php_quo allows [0-7]{1,3} and x[0-9A-Fa-f]{1,2}\n\tone: { _1: /(?=\\n)/ },\n\tnum: { _1: /()/ },\n\n\tsql_apo: { esc: /\\\\/, _0: /''/, _1: /'/ },\n\tsql_quo: { esc: /\\\\/, _0: /\"\"/, _1: /\"/ },\n\tsql_var: { _1: /(?=[^_.\$a-zA-Z0-9])/ },\n\tsqlite_apo: { _0: /''/, _1: /'/ },\n\tsqlite_quo: { _0: /\"\"/, _1: /\"/ },\n\tbac: { _1: /`/ },\n\tbra: { _1: /]/ }\n};\n\n// string: \$key stands for key in jush.links, \$val stands for found string\n// array: [0] is base, other elements correspond to () in jush.links2, \$key stands for text of selected element, \$1 stands for found string\njush.urls = { };\njush.links = { };\njush.links2 = { }; // first and last () is used as delimiter\n/** Get callback for autocompletition\n* @param string escaped empty identifier, e.g. `` for MySQL or [] for MS SQL\n* @param Object<string, Array<string>> keys are table names, values are lists of columns\n* @return Function see autocomplete()\n*/\njush.autocompleteSql = function (esc, tablesColumns) {\n\t/**\n\t* key: regular expression; ' ' will be expanded to '\\\\s+', '\\\\w' to esc[0]+'?\\\\w'+esc[1]+'?', '\$' will be appended\n\t* value: list of autocomplete words; '?' means to not use the word if it's already in the current query\n\t*/\n\tconst keywordsDefault = {\n\t\t'^': ['SELECT', 'INSERT INTO', 'UPDATE', 'DELETE FROM', 'EXPLAIN'],\n\t\t'^EXPLAIN ': ['SELECT'],\n\t\t'^INSERT ': ['IGNORE'],\n\t\t'^INSERT .+\\\\) ': ['?VALUES', 'ON DUPLICATE KEY UPDATE'],\n\t\t'^UPDATE \\\\w+ ': ['SET'],\n\t\t'^UPDATE \\\\w+ SET .+ ': ['?WHERE'],\n\t\t'^DELETE FROM \\\\w+ ': ['WHERE'],\n\t\t' JOIN \\\\w+(( AS)? (?!(ON|USING|AS) )\\\\w+)? ': ['ON', 'USING'],\n\t\t'\\\\bSELECT ': ['*', 'DISTINCT'],\n\t\t'\\\\bSELECT .+ ': ['?FROM'],\n\t\t'\\\\bSELECT (?!.* (WHERE|GROUP BY|HAVING|ORDER BY|LIMIT) ).+ FROM .+ ': ['INNER JOIN', 'LEFT JOIN', '?WHERE'],\n\t\t'\\\\bSELECT (?!.* (HAVING|ORDER BY|LIMIT|OFFSET) ).+ FROM .+ ': ['?GROUP BY'],\n\t\t'\\\\bSELECT (?!.* (ORDER BY|LIMIT|OFFSET) ).+ FROM .+ ': ['?HAVING'],\n\t\t'\\\\bSELECT (?!.* (LIMIT|OFFSET) ).+ FROM .+ ': ['?ORDER BY'], // this matches prefixes without LIMIT|OFFSET and offers ORDER BY if it's not already used in prefix or suffix\n\t\t'\\\\bSELECT (?!.* (OFFSET) ).+ FROM .+ ': ['?LIMIT', '?OFFSET'],\n\t\t' ORDER BY (?!.* (LIMIT|OFFSET) ).+ ': ['DESC'],\n\t};\n\t\n\t/** Get list of strings for autocompletion\n\t* @param string\n\t* @param string\n\t* @param string\n\t* @return Object<string, number> keys are words, values are offsets\n\t*/\n\tfunction autocomplete(state, before, after) {\n\t\tif (/^(one|com|sql_apo|sqlite_apo)\$/.test(state)) {\n\t\t\treturn {};\n\t\t}\n\t\tbefore = before\n\t\t\t.replace(/\\/\\*.*?\\*\\/|\\s--[^\\n]*|'[^']+'/s, '') // strip comments and strings\n\t\t\t.replace(/.*;/s, '') // strip previous query\n\t\t\t.trimStart()\n\t\t;\n\t\tafter = after.replace(/;.*/s, ''); // strip next query\n\t\tconst query = before + after;\n\t\tconst allTables = Object.keys(tablesColumns);\n\t\tconst usedTables = findTables(query); // tables used by the current query\n\t\tconst uniqueColumns = {};\n\t\tfor (const table of Object.values(usedTables)) {\n\t\t\tfor (const column of tablesColumns[table]) {\n\t\t\t\tuniqueColumns[column] = 0;\n\t\t\t}\n\t\t}\n\t\tconst columns = Object.keys(uniqueColumns);\n\t\tif (columns.length > 50) {\n\t\t\tcolumns.length = 0;\n\t\t}\n\t\tif (Object.keys(usedTables).length > 1) {\n\t\t\tfor (const alias in usedTables) {\n\t\t\t\tcolumns.push(alias + '.');\n\t\t\t}\n\t\t}\n\t\t\n\t\tconst preferred = {\n\t\t\t'\\\\b(FROM|INTO|^UPDATE|JOIN) ': allTables, // all tables including the current ones (self-join)\n\t\t\t'\\\\b(^INSERT|USING) [^(]*\\\\(([^)]+, )?': columns, // offer columns right after '(' or after ','\n\t\t\t'(^UPDATE .+ SET| DUPLICATE KEY UPDATE| BY) (.+, )?': columns,\n\t\t\t' (WHERE|HAVING|AND|OR|ON|=) ': columns,\n\t\t};\n\t\tkeywordsDefault['\\\\bSELECT( DISTINCT)? (?!.* FROM )(.+, )?'] = columns; // this is not in preferred because we prefer '*'\n\t\t\n\t\tconst context = before.replace(escRe('[\\\\w`]+\$'), ''); // in 'UPDATE tab.`co', context is 'UPDATE tab.'\n\t\tbefore = before.replace(escRe('.*[^\\\\w`]', 's'), ''); // in 'UPDATE tab.`co', before is '`co'\n\t\t\n\t\tconst thisColumns = []; // columns in the current table ('table.')\n\t\tconst match = context.match(escRe('`?(\\\\w+)`?\\\\.\$'));\n\t\tif (match) {\n\t\t\tlet table = match[1];\n\t\t\tif (!tablesColumns[table]) {\n\t\t\t\ttable = usedTables[table];\n\t\t\t}\n\t\t\tif (tablesColumns[table]) {\n\t\t\t\tthisColumns.push(...tablesColumns[table]);\n\t\t\t\tpreferred['\\\\.'] = thisColumns;\n\t\t\t}\n\t\t}\n\n\t\tif (query.includes(esc[0]) && !/^\\w/.test(before)) { // if there's any ` in the query, use ` everywhere unless the user starts typing letters\n\t\t\tallTables.forEach(addEsc);\n\t\t\tcolumns.forEach(addEsc);\n\t\t\tthisColumns.forEach(addEsc);\n\t\t}\n\t\t\n\t\tconst ac = {};\n\t\tfor (const keywords of [preferred, keywordsDefault]) {\n\t\t\tfor (const re in keywords) {\n\t\t\t\tif (context.match(escRe(re.replace(/ /g, '\\\\s+').replace(/\\\\w\\+/g, '`?\\\\w+`?') + '\$', 'is'))) {\n\t\t\t\t\tfor (let keyword of keywords[re]) {\n\t\t\t\t\t\tif (keyword[0] == '?') {\n\t\t\t\t\t\t\tkeyword = keyword.substring(1);\n\t\t\t\t\t\t\tif (query.match(new RegExp('\\\\s+' + keyword + '\\\\s+', 'i'))) {\n\t\t\t\t\t\t\t\tcontinue;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t\tif (keyword.length > before.length && keyword.toUpperCase().startsWith(before.toUpperCase())) {\n\t\t\t\t\t\t\tconst isCol = (keywords[re] == columns || keywords[re] == thisColumns);\n\t\t\t\t\t\t\tac[keyword + (isCol ? '' : ' ')] = before.length;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t\t\n\t\treturn ac;\n\t}\n\t\n\tfunction addEsc(val, key, array) {\n\t\tarray[key] = esc[0] + val.replace(/\\.?\$/, esc[1] + '\$&');\n\t}\n\n\t/** Change odd ` to esc[0], even to esc[1] */\n\tfunction escRe(re, flags) {\n\t\tlet i = 0;\n\t\treturn new RegExp(re.replace(/`/g, () => (esc[0] == '[' ? '\\\\' : '') + esc[i++ % 2]), flags);\n\t}\n\n\t/** @return Object<string, string> key is alias, value is actual table */\n\tfunction findTables(query) {\n\t\tconst matches = query.matchAll(escRe('\\\\b(FROM|JOIN|INTO|UPDATE)\\\\s+(\\\\w+|`.+?`)((\\\\s+AS)?\\\\s+((?!(LEFT|INNER|JOIN|ON|USING|WHERE|GROUP|HAVING|ORDER|LIMIT)\\\\b)\\\\w+|`.+?`))?', 'gi')); //! handle `abc``def`\n\t\tconst result = {};\n\t\tfor (const match of matches) {\n\t\t\tconst table = match[2].replace(escRe('^`|`\$', 'g'), '');\n\t\t\tconst alias = (match[5] ? match[5].replace(escRe('^`|`\$', 'g'), '') : table);\n\t\t\tif (tablesColumns[table]) {\n\t\t\t\tresult[alias] = table;\n\t\t\t}\n\t\t}\n\t\tif (!Object.keys(result).length) {\n\t\t\tfor (const table in tablesColumns) {\n\t\t\t\tresult[table] = table;\n\t\t\t}\n\t\t}\n\t\treturn result;\n\t}\n\n\t// we open the autocomplete on word character, space, '(', '.' and '`'; textarea also triggers it on Backspace and Ctrl+Space\n\tautocomplete.openBy = escRe('^[\\\\w`(. ]\$'); //! ignore . in 1.23\n\n\treturn autocomplete;\n};\njush.textarea = (function () {\n\t//! IE sometimes inserts empty <p> in start of a string when newline is entered inside\n\t\n\tfunction findSelPos(pre) {\n\t\tvar sel = getSelection();\n\t\tif (sel.rangeCount) {\n\t\t\tvar range = sel.getRangeAt(0);\n\t\t\treturn findPosition(pre, range.startContainer, range.startOffset);\n\t\t}\n\t}\n\n\tfunction findPosition(el, container, offset) {\n\t\tvar pos = { pos: 0 };\n\t\tfindPositionRecurse(el, container, offset, pos);\n\t\treturn pos.pos;\n\t}\n\n\tfunction findPositionRecurse(child, container, offset, pos) {\n\t\tif (child.nodeType == 3) {\n\t\t\tif (child == container) {\n\t\t\t\tpos.pos += offset;\n\t\t\t\treturn true;\n\t\t\t}\n\t\t\tpos.pos += child.textContent.length;\n\t\t} else if (child == container) {\n\t\t\tfor (var i = 0; i < offset; i++) {\n\t\t\t\tfindPositionRecurse(child.childNodes[i], container, offset, pos);\n\t\t\t}\n\t\t\treturn true;\n\t\t} else {\n\t\t\tif (/^(br|div)\$/i.test(child.tagName)) {\n\t\t\t\tpos.pos++;\n\t\t\t}\n\t\t\tfor (var i = 0; i < child.childNodes.length; i++) {\n\t\t\t\tif (findPositionRecurse(child.childNodes[i], container, offset, pos)) {\n\t\t\t\t\treturn true;\n\t\t\t\t}\n\t\t\t}\n\t\t\tif (/^p\$/i.test(child.tagName)) {\n\t\t\t\tpos.pos++;\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction findOffset(el, pos) {\n\t\treturn findOffsetRecurse(el, { pos: pos });\n\t}\n\t\n\tfunction findOffsetRecurse(child, pos) {\n\t\tif (child.nodeType == 3) { // 3 - TEXT_NODE\n\t\t\tif (child.textContent.length >= pos.pos) {\n\t\t\t\treturn { container: child, offset: pos.pos };\n\t\t\t}\n\t\t\tpos.pos -= child.textContent.length;\n\t\t} else {\n\t\t\tfor (var i = 0; i < child.childNodes.length; i++) {\n\t\t\t\tif (/^br\$/i.test(child.childNodes[i].tagName)) {\n\t\t\t\t\tif (!pos.pos) {\n\t\t\t\t\t\treturn { container: child, offset: i };\n\t\t\t\t\t}\n\t\t\t\t\tpos.pos--;\n\t\t\t\t\tif (!pos.pos && i == child.childNodes.length - 1) { // last invisible <br>\n\t\t\t\t\t\treturn { container: child, offset: i };\n\t\t\t\t\t}\n\t\t\t\t} else {\n\t\t\t\t\tvar result = findOffsetRecurse(child.childNodes[i], pos);\n\t\t\t\t\tif (result) {\n\t\t\t\t\t\treturn result;\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction setSelPos(pre, pos) {\n\t\tif (pos) {\n\t\t\tvar start = findOffset(pre, pos);\n\t\t\tif (start) {\n\t\t\t\tvar range = document.createRange();\n\t\t\t\trange.setStart(start.container, start.offset);\n\t\t\t\tvar sel = getSelection();\n\t\t\t\tsel.removeAllRanges();\n\t\t\t\tsel.addRange(range);\n\t\t\t}\n\t\t}\n\t}\n\n\tfunction setText(pre, text, end) {\n\t\tvar lang = 'txt';\n\t\tif (text.length < 1e4) { // highlighting is slow with most languages\n\t\t\tvar match = /(^|\\s)(?:jush|language)-(\\S+)/.exec(pre.jushTextarea.className);\n\t\t\tlang = (match ? match[2] : 'htm');\n\t\t}\n\t\tvar html = jush.highlight(lang, text).replace(/\\n/g, '<br>');\n\t\tsetHTML(pre, html, text, end);\n\t\tif (openAc) {\n\t\t\topenAutocomplete(pre);\n\t\t\topenAc = false;\n\t\t} else {\n\t\t\tcloseAutocomplete();\n\t\t}\n\t}\n\t\n\tfunction setHTML(pre, html, text, pos) {\n\t\tpre.innerHTML = html;\n\t\tpre.lastHTML = pre.innerHTML; // not html because IE reformats the string\n\t\tpre.jushTextarea.value = text;\n\t\tsetSelPos(pre, pos);\n\t}\n\t\n\tfunction keydown(event) {\n\t\tconst ctrl = (event.ctrlKey || event.metaKey);\n\t\tif (!event.altKey) {\n\t\t\tif (!ctrl && acEl.options.length) {\n\t\t\t\tconst select =\n\t\t\t\t\t(event.key == 'ArrowDown' ? Math.min(acEl.options.length - 1, acEl.selectedIndex + 1) :\n\t\t\t\t\t(event.key == 'ArrowUp' ? Math.max(0, acEl.selectedIndex - 1) :\n\t\t\t\t\t(event.key == 'PageDown' ? Math.min(acEl.options.length - 1, acEl.selectedIndex + acEl.size) :\n\t\t\t\t\t(event.key == 'PageUp' ? Math.max(0, acEl.selectedIndex - acEl.size) :\n\t\t\t\t\tnull))))\n\t\t\t\t;\n\t\t\t\tif (select !== null) {\n\t\t\t\t\tacEl.selectedIndex = select;\n\t\t\t\t\treturn false;\n\t\t\t\t}\n\t\t\t\tif (/^(Enter|Tab)\$/.test(event.key) && !event.shiftKey) {\n\t\t\t\t\tinsertAutocomplete(this);\n\t\t\t\t\treturn false;\n\t\t\t\t}\n\t\t\t}\n\t\t\t\n\t\t\tif (ctrl) {\n\t\t\t\tif (event.key == ' ') {\n\t\t\t\t\topenAutocomplete(this);\n\t\t\t\t}\n\t\t\t} else if (autocomplete.openBy && (autocomplete.openBy.test(event.key) || event.key == 'Backspace' || (event.key == 'Enter' && event.shiftKey))) {\n\t\t\t\topenAc = true;\n\t\t\t} else if (/^(Escape|ArrowLeft|ArrowRight|Home|End)\$/.test(event.key)) {\n\t\t\t\tcloseAutocomplete();\n\t\t\t}\n\t\t}\n\t\t\n\t\tif (ctrl && !event.altKey) {\n\t\t\tvar isUndo = (event.keyCode == 90); // 90 - z\n\t\t\tvar isRedo = (event.keyCode == 89 || (event.keyCode == 90 && event.shiftKey)); // 89 - y\n\t\t\tif (isUndo || isRedo) {\n\t\t\t\tif (isRedo) {\n\t\t\t\t\tif (this.jushUndoPos + 1 < this.jushUndo.length) {\n\t\t\t\t\t\tthis.jushUndoPos++;\n\t\t\t\t\t\tvar undo = this.jushUndo[this.jushUndoPos];\n\t\t\t\t\t\tsetText(this, undo.text, undo.end)\n\t\t\t\t\t}\n\t\t\t\t} else if (this.jushUndoPos >= 0) {\n\t\t\t\t\tthis.jushUndoPos--;\n\t\t\t\t\tvar undo = this.jushUndo[this.jushUndoPos] || { html: '', text: '' };\n\t\t\t\t\tsetText(this, undo.text, this.jushUndo[this.jushUndoPos + 1].start);\n\t\t\t\t}\n\t\t\t\treturn false;\n\t\t\t}\n\t\t} else {\n\t\t\tsetLastPos(this);\n\t\t}\n\t}\n\t\n\tconst maxSize = 8;\n\tconst acEl = document.createElement('select');\n\tacEl.size = maxSize;\n\tacEl.className = 'jush-autocomplete';\n\tacEl.style.position = 'absolute';\n\tacEl.style.zIndex = 1;\n\tacEl.onclick = () => {\n\t\tinsertAutocomplete(pre);\n\t};\n\topenAc = false;\n\tcloseAutocomplete();\n\n\tfunction findState(node) {\n\t\tlet match;\n\t\twhile (node && (!/^(CODE|PRE)\$/.test(node.tagName) || !(match = node.className.match(/(^|\\s)jush-(\\w+)/)))) {\n\t\t\tnode = node.parentElement;\n\t\t}\n\t\treturn (match ? match[2] : '');\n\t}\n\n\tfunction openAutocomplete(pre) {\n\t\tconst prevSelected = acEl.options[acEl.selectedIndex];\n\t\tcloseAutocomplete();\n\t\tconst sel = getSelection();\n\t\tif (sel.rangeCount) {\n\t\t\tconst range = sel.getRangeAt(0);\n\t\t\tconst pos = findSelPos(pre);\n\t\t\tconst state = findState(range.startContainer);\n\t\t\tif (state) {\n\t\t\t\tconst ac = autocomplete(\n\t\t\t\t\tstate,\n\t\t\t\t\tpre.innerText.substring(0, pos),\n\t\t\t\t\tpre.innerText.substring(pos)\n\t\t\t\t);\n\t\t\t\tif (Object.keys(ac).length) {\n\t\t\t\t\tlet select = 0;\n\t\t\t\t\tfor (const word in ac) {\n\t\t\t\t\t\tconst option = document.createElement('option');\n\t\t\t\t\t\toption.value = ac[word];\n\t\t\t\t\t\toption.textContent = word;\n\t\t\t\t\t\tacEl.append(option);\n\t\t\t\t\t\tif (prevSelected && prevSelected.textContent == word) {\n\t\t\t\t\t\t\tselect = acEl.options.length - 1;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t\tacEl.selectedIndex = select;\n\t\t\t\t\tacEl.size = Math.min(Math.max(acEl.options.length, 2), maxSize);\n\t\t\t\t\tpositionAutocomplete();\n\t\t\t\t\tacEl.style.display = '';\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction positionAutocomplete() {\n\t\tconst sel = getSelection();\n\t\tif (sel.rangeCount && acEl.options.length) {\n\t\t\tconst pos = findSelPos(pre);\n\t\t\tconst range = sel.getRangeAt(0);\n\t\t\tconst range2 = range.cloneRange();\n\t\t\trange2.setStart(range.startContainer, Math.max(0, range.startOffset - acEl.options[0].value)); // autocompletions currently couldn't cross container boundary\n\t\t\tconst span = document.createElement('span'); // collapsed ranges have empty bounding rect\n\t\t\trange2.insertNode(span);\n\t\t\tacEl.style.left = span.offsetLeft + 'px';\n\t\t\tacEl.style.top = (span.offsetTop + 20) + 'px';\n\t\t\tspan.remove();\n\t\t\tsetSelPos(pre, pos); // required on iOS\n\t\t}\n\t}\n\t\n\tfunction closeAutocomplete() {\n\t\tacEl.options.length = 0;\n\t\tacEl.style.display = 'none';\n\t}\n\t\n\tfunction insertAutocomplete(pre) {\n\t\tconst sel = getSelection();\n\t\tconst range = sel.rangeCount && sel.getRangeAt(0);\n\t\tif (range) {\n\t\t\tconst insert = acEl.options[acEl.selectedIndex].textContent;\n\t\t\tconst offset = +acEl.options[acEl.selectedIndex].value;\n\t\t\tforceNewUndo = true;\n\t\t\tpre.lastPos = findSelPos(pre);\n\t\t\tconst start = findOffset(pre, pre.lastPos - offset);\n\t\t\tif (start) {\n\t\t\t\trange.setStart(start.container, start.offset);\n\t\t\t}\n\t\t\tdocument.execCommand('insertText', false, insert);\n\t\t\topenAutocomplete(pre);\n\t\t}\n\t}\n\t\n\tfunction setLastPos(pre) {\n\t\tif (pre.lastPos === undefined) {\n\t\t\tpre.lastPos = findSelPos(pre);\n\t\t}\n\t}\n\t\n\tvar forceNewUndo = true;\n\t\n\tfunction highlight(pre) {\n\t\tvar start = pre.lastPos;\n\t\tpre.lastPos = undefined;\n\t\tvar innerHTML = pre.innerHTML;\n\t\tif (innerHTML != pre.lastHTML) {\n\t\t\tvar end = findSelPos(pre);\n\t\t\tinnerHTML = innerHTML.replace(/<br>((<\\/[^>]+>)*<\\/?div>)(?!\$)/gi, function (all, rest) {\n\t\t\t\tif (end) {\n\t\t\t\t\tend--;\n\t\t\t\t}\n\t\t\t\treturn rest;\n\t\t\t});\n\t\t\tpre.innerHTML = innerHTML\n\t\t\t\t.replace(/<(br|div)\\b[^>]*>/gi, '\\n') // Firefox, Chrome\n\t\t\t\t.replace(/&nbsp;(<\\/[pP]\\b)/g, '\$1') // IE\n\t\t\t\t.replace(/<\\/p\\b[^>]*>(\$|<p\\b[^>]*>)/gi, '\\n') // IE\n\t\t\t\t.replace(/(&nbsp;)+\$/gm, '') // Chrome for some users\n\t\t\t;\n\t\t\tsetText(pre, pre.textContent.replace(/\\u00A0/g, ' '), end);\n\t\t\tpre.jushUndo.length = pre.jushUndoPos + 1;\n\t\t\tif (forceNewUndo || !pre.jushUndo.length || pre.jushUndo[pre.jushUndoPos].end !== start) {\n\t\t\t\tpre.jushUndo.push({ text: pre.jushTextarea.value, start: start, end: (forceNewUndo ? undefined : end) });\n\t\t\t\tpre.jushUndoPos++;\n\t\t\t\tforceNewUndo = false;\n\t\t\t} else {\n\t\t\t\tpre.jushUndo[pre.jushUndoPos].text = pre.jushTextarea.value;\n\t\t\t\tpre.jushUndo[pre.jushUndoPos].end = end;\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction input() {\n\t\thighlight(this);\n\t}\n\t\n\tfunction paste(event) {\n\t\tif (event.clipboardData) {\n\t\t\tsetLastPos(this);\n\t\t\tif (document.execCommand('insertHTML', false, jush.htmlspecialchars(event.clipboardData.getData('text')))) { // Opera doesn't support insertText\n\t\t\t\tevent.preventDefault();\n\t\t\t}\n\t\t\tforceNewUndo = true; // highlighted in input\n\t\t}\n\t}\n\t\n\tfunction click(event) {\n\t\tif ((event.ctrlKey || event.metaKey) && event.target.href) {\n\t\t\topen(event.target.href);\n\t\t}\n\t\tcloseAutocomplete();\n\t}\n\t\n\tlet pre;\n\tlet autocomplete = () => ({});\n\taddEventListener('resize', positionAutocomplete);\n\t\n\treturn function textarea(el, autocompleter) {\n\t\tif (!window.getSelection) {\n\t\t\treturn;\n\t\t}\n\t\tif (autocompleter) {\n\t\t\tautocomplete = autocompleter;\n\t\t}\n\t\tpre = document.createElement('pre');\n\t\tpre.contentEditable = true;\n\t\tpre.className = el.className + ' jush';\n\t\tpre.style.border = '1px inset #ccc';\n\t\tpre.style.width = el.clientWidth + 'px';\n\t\tpre.style.height = el.clientHeight + 'px';\n\t\tpre.style.padding = '3px';\n\t\tpre.style.overflow = 'auto';\n\t\tpre.style.resize = 'both';\n\t\tif (el.wrap != 'off') {\n\t\t\tpre.style.whiteSpace = 'pre-wrap';\n\t\t}\n\t\tpre.jushTextarea = el;\n\t\tpre.jushUndo = [ ];\n\t\tpre.jushUndoPos = -1;\n\t\tpre.onkeydown = keydown;\n\t\tpre.oninput = input;\n\t\tpre.onpaste = paste;\n\t\tpre.onclick = click;\n\t\tpre.appendChild(document.createTextNode(el.value));\n\t\thighlight(pre);\n\t\tif (el.spellcheck === false) {\n\t\t\tpre.spellcheck = false;\n\t\t}\n\t\tel.before(pre);\n\t\tel.before(acEl);\n\t\tif (document.activeElement === el) {\n\t\t\tpre.focus();\n\t\t\tif (!el.value) {\n\t\t\t\topenAutocomplete(pre);\n\t\t\t}\n\t\t}\n\t\tacEl.style.font = getComputedStyle(pre).font;\n\t\tel.style.display = 'none';\n\t\treturn pre;\n\t};\n})();\njush.tr.txt = { php: jush.php };\njush.tr.js = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_obj: /\\s*\\{/, _1: /}/, js_code: /()/ };\njush.tr.js_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, js_doc: /\\/\\*\\*/, com: /\\/\\*/, num: jush.num, js_write: /(\\b)(write(?:ln)?)(\\()/, js_http: /(\\.)(setRequestHeader|getResponseHeader)(\\()/, js: /\\{/, _3: /(<)(\\/script)(>)/i, _2: /}/, _1: /[^.\\])}\$\\w\\s]/ };\njush.tr.js_write = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_write_code: /()/ };\njush.tr.js_http = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_http_code: /()/ };\njush.tr.js_write_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_write: /\\(/, _2: /\\)/, _1: /[^\\])}\$\\w\\s]/ };\njush.tr.js_http_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_http: /\\(/, _2: /\\)/, _1: /[^\\])}\$\\w\\s]/ };\njush.tr.js_one = { php: jush.php, _1: /\\n/, _3: /(<)(\\/script)(>)/i };\njush.tr.js_reg = { php: jush.php, esc: /\\\\/, js_reg_bra: /\\[/, _1: /\\/[a-z]*/i }; //! highlight regexp\njush.tr.js_reg_bra = { php: jush.php, esc: /\\\\/, _1: /]/ };\njush.tr.js_doc = { _1: /\\*\\// };\njush.tr.js_arr = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_arr: /\\[/, js_obj: /\\{/, _1: /]/ };\njush.tr.js_obj = { php: jush.php, js_one: /\\s*\\/\\//, com: /\\s*\\/\\*/, js_val: /:/, _1: /\\s*}/, js_key: /()/ };\njush.tr.js_val = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_arr: /\\[/, js_obj: /\\{/, _1: /,|(?=})/ };\njush.tr.js_key = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, _1: /(?=[:}])/ };\njush.tr.js_bac = { php: jush.php, esc: /\\\\/, js: /\\\$\\{/, _1: /`/ };\n\njush.urls.js_write = 'https://developer.mozilla.org/en/docs/DOM/\$key.\$val';\njush.urls.js_http = 'https://www.w3.org/TR/XMLHttpRequest/#the-\$val-\$key';\njush.urls.js = ['https://developer.mozilla.org/en/\$key',\n\t'JavaScript/Reference/Global_Objects/\$1',\n\t'JavaScript/Reference/Statements/\$1',\n\t'JavaScript/Reference/Statements/do...while',\n\t'JavaScript/Reference/Statements/if...else',\n\t'JavaScript/Reference/Statements/try...catch',\n\t'JavaScript/Reference/Operators/Special/\$1',\n\t'DOM/document.\$1', 'DOM/element.\$1', 'DOM/event.\$1', 'DOM/form.\$1', 'DOM/table.\$1', 'DOM/window.\$1',\n\t'https://www.w3.org/TR/XMLHttpRequest/',\n\t'JavaScript/Reference/Global_Objects/Array.\$1',\n\t'JavaScript/Reference/Global_Objects/Array\$1',\n\t'JavaScript/Reference/Global_Objects/Date\$1',\n\t'JavaScript/Reference/Global_Objects/Function\$1',\n\t'JavaScript/Reference/Global_Objects/Number\$1',\n\t'JavaScript/Reference/Global_Objects/RegExp\$1',\n\t'JavaScript/Reference/Global_Objects/String\$1'\n];\njush.urls.js_doc = ['https://code.google.com/p/jsdoc-toolkit/wiki/Tag\$key',\n\t'\$1', 'Param', 'Augments', '\$1'\n];\n\njush.links.js_write = { 'document': /^(write|writeln)\$/ };\njush.links.js_http = { 'method': /^(setRequestHeader|getResponseHeader)\$/ };\n\njush.links2.js = /(\\b)(String\\.fromCharCode|Date\\.(?:parse|UTC)|Math\\.(?:E|LN2|LN10|LOG2E|LOG10E|PI|SQRT1_2|SQRT2|abs|acos|asin|atan|atan2|ceil|cos|exp|floor|log|max|min|pow|random|round|sin|sqrt|tan)|Array|Boolean|Date|Error|Function|JavaArray|JavaClass|JavaObject|JavaPackage|Math|Number|Object|Packages|RegExp|String|Infinity|JSON|NaN|undefined|Error|EvalError|RangeError|ReferenceError|SyntaxError|TypeError|URIError|decodeURI|decodeURIComponent|encodeURI|encodeURIComponent|eval|isFinite|isNaN|parseFloat|parseInt|(break|continue|for|function|return|switch|throw|var|while|with)|(do)|(if|else)|(try|catch|finally)|(delete|in|instanceof|new|this|typeof|void)|(alinkColor|anchors|applets|bgColor|body|characterSet|compatMode|contentType|cookie|defaultView|designMode|doctype|documentElement|domain|embeds|fgColor|forms|height|images|implementation|lastModified|linkColor|links|plugins|popupNode|referrer|styleSheets|title|tooltipNode|URL|vlinkColor|width|clear|createAttribute|createDocumentFragment|createElement|createElementNS|createEvent|createNSResolver|createRange|createTextNode|createTreeWalker|evaluate|execCommand|getElementById|getElementsByName|importNode|loadOverlay|queryCommandEnabled|queryCommandIndeterm|queryCommandState|queryCommandValue|write|writeln)|(attributes|childNodes|className|clientHeight|clientLeft|clientTop|clientWidth|dir|firstChild|id|innerHTML|lang|lastChild|localName|name|namespaceURI|nextSibling|nodeName|nodeType|nodeValue|offsetHeight|offsetLeft|offsetParent|offsetTop|offsetWidth|ownerDocument|parentNode|prefix|previousSibling|scrollHeight|scrollLeft|scrollTop|scrollWidth|style|tabIndex|tagName|textContent|addEventListener|appendChild|blur|click|cloneNode|dispatchEvent|focus|getAttribute|getAttributeNS|getAttributeNode|getAttributeNodeNS|getElementsByTagName|getElementsByTagNameNS|hasAttribute|hasAttributeNS|hasAttributes|hasChildNodes|insertBefore|item|normalize|removeAttribute|removeAttributeNS|removeAttributeNode|removeChild|removeEventListener|replaceChild|scrollIntoView|setAttribute|setAttributeNS|setAttributeNode|setAttributeNodeNS|supports|onblur|onchange|onclick|ondblclick|onfocus|onkeydown|onkeypress|onkeyup|onmousedown|onmousemove|onmouseout|onmouseover|onmouseup|onresize)|(altKey|bubbles|button|cancelBubble|cancelable|clientX|clientY|ctrlKey|currentTarget|detail|eventPhase|explicitOriginalTarget|isChar|layerX|layerY|metaKey|originalTarget|pageX|pageY|relatedTarget|screenX|screenY|shiftKey|target|timeStamp|type|view|which|initEvent|initKeyEvent|initMouseEvent|initUIEvent|stopPropagation|preventDefault)|(elements|name|acceptCharset|action|enctype|encoding|method|submit|reset)|(caption|tHead|tFoot|rows|tBodies|align|bgColor|border|cellPadding|cellSpacing|frame|rules|summary|width|createTHead|deleteTHead|createTFoot|deleteTFoot|createCaption|deleteCaption|insertRow|deleteRow)|(content|closed|controllers|crypto|defaultStatus|directories|document|frameElement|frames|history|innerHeight|innerWidth|location|locationbar|menubar|name|navigator|opener|outerHeight|outerWidth|pageXOffset|pageYOffset|parent|personalbar|pkcs11|screen|availTop|availLeft|availHeight|availWidth|colorDepth|height|left|pixelDepth|top|width|scrollbars|scrollMaxX|scrollMaxY|scrollX|scrollY|self|sidebar|status|statusbar|toolbar|window|alert|atob|back|btoa|captureEvents|clearInterval|clearTimeout|close|confirm|dump|escape|find|forward|getAttention|getComputedStyle|getSelection|home|moveBy|moveTo|open|openDialog|print|prompt|releaseEvents|resizeBy|resizeTo|scroll|scrollBy|scrollByLines|scrollByPages|scrollTo|setInterval|setTimeout|sizeToContent|stop|unescape|updateCommands|onabort|onclose|ondragdrop|onerror|onload|onpaint|onreset|onscroll|onselect|onsubmit|onunload)|(XMLHttpRequest)|(length))\\b|(\\.(?:pop|push|reverse|shift|sort|splice|unshift|concat|join|slice)|(\\.(?:getDate|getDay|getFullYear|getHours|getMilliseconds|getMinutes|getMonth|getSeconds|getTime|getTimezoneOffset|getUTCDate|getUTCDay|getUTCFullYear|getUTCHours|getUTCMilliseconds|getUTCMinutes|getUTCMonth|getUTCSeconds|setDate|setFullYear|setHours|setMilliseconds|setMinutes|setMonth|setSeconds|setTime|setUTCDate|setUTCFullYear|setUTCHours|setUTCMilliseconds|setUTCMinutes|setUTCMonth|setUTCSeconds|toDateString|toLocaleDateString|toLocaleTimeString|toTimeString|toUTCString))|(\\.(?:apply|call))|(\\.(?:toExponential|toFixed|toPrecision))|(\\.(?:exec|test))|(\\.(?:charAt|charCodeAt|concat|indexOf|lastIndexOf|localeCompare|match|replace|search|slice|split|substr|substring|toLocaleLowerCase|toLocaleUpperCase|toLowerCase|toUpperCase)))(\\s*\\(|\$)/g; // collisions: bgColor, height, width, length, name\njush.links2.js_doc = /(^[ \\t]*|\\n\\s*\\*\\s*|(?={))(@(?:augments|author|borrows|class|constant|constructor|constructs|default|deprecated|description|event|example|field|fileOverview|function|ignore|inner|lends|memberOf|name|namespace|param|private|property|public|requires|returns|see|since|static|throws|type|version)|(@argument)|(@extends)|(\\{@link))(\\b)/g;\njush.tr.sql = { one: /-- |#|--(?=\\n|\$)/, com_code: /\\/\\*![0-9]*|\\*\\//, com: /\\/\\*/, sql_sqlset: /(\\s*)(SET)(\\s+|\$)(?!NAMES\\b|CHARACTER\\b|PASSWORD\\b|(?:GLOBAL\\s+|SESSION\\s+)?TRANSACTION\\b|@[^@]|NEW\\.|OLD\\.)/i, sql_code: /()/ };\njush.tr.sql_code = { sql_apo: /'/, sql_quo: /\"/, bac: /`/, one: /-- |#|--(?=\\n|\$)/, com_code: /\\/\\*![0-9]*|\\*\\//, com: /\\/\\*/, sql_var: /\\B@/, num: jush.num, _1: /;|\\b(THEN|ELSE|LOOP|REPEAT|DO)\\b/i };\njush.tr.sql_sqlset = { one: /-- |#|--(?=\\n|\$)/, com: /\\/\\*/, sqlset_val: /=/, _1: /;|\$/ };\njush.tr.sqlset_val = { sql_apo: /'/, sql_quo: /\"/, bac: /`/, one: /-- |#|--(?=\\n|\$)/, com: /\\/\\*/, _1: /,/, _2: /;|\$/, num: jush.num }; //! comma can be inside function call\njush.tr.sqlset = { _0: /\$/ }; //! jump from SHOW VARIABLES LIKE ''\njush.tr.sqlstatus = { _0: /\$/ }; //! jump from SHOW STATUS LIKE ''\njush.tr.com_code = { _1: /()/ };\n\njush.urls.sql_sqlset = 'https://dev.mysql.com/doc/mysql/en/\$key';\njush.urls.sql = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'alter-event.html', 'alter-table.html', 'alter-view.html', 'analyze-table.html', 'create-event.html', 'create-function.html', 'create-procedure.html', 'create-index.html', 'create-table.html', 'create-trigger.html', 'create-view.html', 'drop-index.html', 'drop-table.html', 'begin-end.html', 'optimize-table.html', 'repair-table.html', 'set-transaction.html', 'show-columns.html', 'show-engines.html', 'show-index.html', 'show-processlist.html', 'show-status.html', 'show-tables.html', 'show-variables.html',\n\t'\$1.html', '\$1-statement.html', 'if-statement.html', 'repeat-statement.html', 'truncate-table.html', 'commit.html', 'savepoints.html', 'lock-tables.html', 'charset-connection.html', 'insert-on-duplicate.html', 'fulltext-search.html', 'example-auto-increment.html',\n\t'comparison-operators.html#operator_\$1', 'comparison-operators.html#function_\$1', 'any-in-some-subqueries.html', 'all-subqueries.html', 'exists-and-not-exists-subqueries.html', 'group-by-modifiers.html', 'string-functions.html#operator_\$1', 'string-comparison-functions.html#operator_\$1', 'regexp.html#operator_\$1', 'regexp.html#operator_regexp', 'logical-operators.html#operator_\$1', 'control-flow-functions.html#operator_\$1', 'arithmetic-functions.html#operator_\$1', 'cast-functions.html#operator_\$1', 'date-and-time-functions.html#function_\$1', 'date-and-time-functions.html#function_date-add',\n\t'', // keywords without link\n\t'numeric-type-syntax.html', 'date-and-time-type-syntax.html', 'string-type-syntax.html', 'mysql-spatial-datatypes.html',\n\t'mathematical-functions.html#function_\$1', 'information-functions.html#function_\$1',\n\t'\$1-storage-engine.html', 'merge-storage-engine.html',\n\t'partitioning-range.html', 'partitioning-list.html', 'partitioning-columns.html', 'partitioning-hash.html', 'partitioning-linear-hash.html', 'partitioning-key.html',\n\t'comparison-operators.html#function_\$1', 'control-flow-functions.html#function_\$1', 'string-functions.html#function_\$1', 'string-comparison-functions.html#function_\$1', 'mathematical-functions.html#function_\$1', 'date-and-time-functions.html#function_\$1', 'cast-functions.html#function_\$1', 'xml-functions.html#function_\$1', 'bit-functions.html#function_\$1', 'encryption-functions.html#function_\$1', 'information-functions.html#function_\$1', 'miscellaneous-functions.html#function_\$1', 'group-by-functions.html#function_\$1',\n\t'functions-to-convert-geometries-between-formats.html#function_asbinary',\n\t'functions-to-convert-geometries-between-formats.html#function_astext',\n\t'functions-for-testing-spatial-relations-between-geometric-objects.html#function_\$1',\n\t'functions-that-create-new-geometries-from-existing-ones.html#function_\$1',\n\t'geometry-property-functions.html#function_\$1',\n\t'gis-wkt-functions.html#function_st-\$1',\n\t'row-subqueries.html',\n\t'fulltext-search.html#function_match'\n];\njush.urls.sqlset = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'innodb-parameters.html#sysvar_\$1',\n\t'mysql-cluster-program-options-mysqld.html#option_mysqld_\$1', 'mysql-cluster-replication-conflict-resolution.html#option_mysqld_\$1', 'mysql-cluster-replication-schema.html', 'mysql-cluster-replication-starting.html', 'mysql-cluster-system-variables.html#sysvar_\$1',\n\t'replication-options-binary-log.html#option_mysqld_\$1', 'replication-options-binary-log.html#sysvar_\$1', 'replication-options-master.html#sysvar_\$1', 'replication-options-slave.html#option_mysqld_log-slave-updates', 'replication-options-slave.html#option_mysqld_\$1', 'replication-options-slave.html#sysvar_\$1', 'replication-options.html#option_mysqld_\$1',\n\t'server-options.html#option_mysqld_big-tables', 'server-options.html#option_mysqld_\$1',\n\t'server-system-variables.html#sysvar_\$1', // previously server-session-variables\n\t'server-system-variables.html#sysvar_low_priority_updates', 'server-system-variables.html#sysvar_max_join_size', 'server-system-variables.html#sysvar_\$1',\n\t'ssl-options.html#option_general_\$1'\n];\njush.urls.sqlstatus = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'server-status-variables.html#statvar_Com_xxx',\n\t'server-status-variables.html#statvar_\$1'\n];\n\njush.links.sql_sqlset = { 'set-statement.html': /.+/ };\n\njush.links2.sql = /(\\b)(ALTER(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+EVENT|(ALTER(?:\\s+ONLINE|\\s+OFFLINE)?(?:\\s+IGNORE)?\\s+TABLE)|(ALTER(?:\\s+ALGORITHM\\s*=\\s*(?:UNDEFINED|MERGE|TEMPTABLE))?(?:\\s+DEFINER\\s*=\\s*\\S+)?(?:\\s+SQL\\s+SECURITY\\s+(?:DEFINER|INVOKER))?\\s+VIEW)|(ANALYZE(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+EVENT)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+FUNCTION)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+PROCEDURE)|(CREATE(?:\\s+ONLINE|\\s+OFFLINE)?(?:\\s+UNIQUE|\\s+FULLTEXT|\\s+SPATIAL)?\\s+INDEX)|(CREATE(?:\\s+TEMPORARY)?\\s+TABLE)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+TRIGGER)|(CREATE(?:\\s+OR\\s+REPLACE)?(?:\\s+ALGORITHM\\s*=\\s*(?:UNDEFINED|MERGE|TEMPTABLE))?(?:\\s+DEFINER\\s*=\\s*\\S+)?(?:\\s+SQL\\s+SECURITY\\s+(?:DEFINER|INVOKER))?\\s+VIEW)|(DROP(?:\\s+ONLINE|\\s+OFFLINE)?\\s+INDEX)|(DROP(?:\\s+TEMPORARY)?\\s+TABLE)|(END)|(OPTIMIZE(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(REPAIR(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(SET(?:\\s+GLOBAL|\\s+SESSION)?\\s+TRANSACTION\\s+ISOLATION\\s+LEVEL)|(SHOW(?:\\s+FULL)?\\s+COLUMNS)|(SHOW(?:\\s+STORAGE)?\\s+ENGINES)|(SHOW\\s+(?:INDEX|INDEXES|KEYS))|(SHOW(?:\\s+FULL)?\\s+PROCESSLIST)|(SHOW(?:\\s+GLOBAL|\\s+SESSION)?\\s+STATUS)|(SHOW(?:\\s+FULL)?\\s+TABLES)|(SHOW(?:\\s+GLOBAL|\\s+SESSION)?\\s+VARIABLES)|(ALTER\\s+(?:DATABASE|SCHEMA)|ALTER\\s+LOGFILE\\s+GROUP|ALTER\\s+SERVER|ALTER\\s+TABLESPACE|BACKUP\\s+TABLE|CACHE\\s+INDEX|CALL|CHANGE\\s+MASTER\\s+TO|CHECK\\s+TABLE|CHECKSUM\\s+TABLE|CREATE\\s+(?:DATABASE|SCHEMA)|CREATE\\s+LOGFILE\\s+GROUP|CREATE\\s+SERVER|CREATE\\s+TABLESPACE|CREATE\\s+USER|DELETE|DESCRIBE|DO|DROP\\s+(?:DATABASE|SCHEMA)|DROP\\s+EVENT|DROP\\s+FUNCTION|DROP\\s+PROCEDURE|DROP\\s+LOGFILE\\s+GROUP|DROP\\s+SERVER|DROP\\s+TABLESPACE|DROP\\s+TRIGGER|DROP\\s+USER|DROP\\s+VIEW|EXPLAIN|FLUSH|GRANT|HANDLER|HELP|INSERT|INSTALL\\s+PLUGIN|JOIN|KILL|LOAD\\s+DATA\\s+FROM\\s+MASTER|LOAD\\s+DATA|LOAD\\s+INDEX|LOAD\\s+XML|PURGE\\s+MASTER\\s+LOGS|RENAME\\s+(?:DATABASE|SCHEMA)|RENAME\\s+TABLE|RENAME\\s+USER|REPLACE|RESET\\s+MASTER|RESET\\s+SLAVE|RESIGNAL|RESTORE\\s+TABLE|REVOKE|SELECT|SET\\s+PASSWORD|SHOW\\s+AUTHORS|SHOW\\s+BINARY\\s+LOGS|SHOW\\s+BINLOG\\s+EVENTS|SHOW\\s+CHARACTER\\s+SET|SHOW\\s+COLLATION|SHOW\\s+CONTRIBUTORS|SHOW\\s+CREATE\\s+(?:DATABASE|SCHEMA)|SHOW\\s+CREATE\\s+TABLE|SHOW\\s+CREATE\\s+VIEW|SHOW\\s+(?:DATABASE|SCHEMA)S|SHOW\\s+ENGINE|SHOW\\s+ERRORS|SHOW\\s+GRANTS|SHOW\\s+MASTER\\s+STATUS|SHOW\\s+OPEN\\s+TABLES|SHOW\\s+PLUGINS|SHOW\\s+PRIVILEGES|SHOW\\s+SCHEDULER\\s+STATUS|SHOW\\s+SLAVE\\s+HOSTS|SHOW\\s+SLAVE\\s+STATUS|SHOW\\s+TABLE\\s+STATUS|SHOW\\s+TRIGGERS|SHOW\\s+WARNINGS|SHOW|SIGNAL|START\\s+SLAVE|STOP\\s+SLAVE|UNINSTALL\\s+PLUGIN|UNION|UPDATE|USE)|(LOOP|LEAVE|ITERATE|WHILE)|(IF|ELSEIF)|(REPEAT|UNTIL)|(TRUNCATE(?:\\s+TABLE)?)|(START\\s+TRANSACTION|BEGIN|COMMIT|ROLLBACK)|(SAVEPOINT|ROLLBACK\\s+TO\\s+SAVEPOINT)|((?:UN)?LOCK\\s+TABLES?)|(SET\\s+NAMES|SET\\s+CHARACTER\\s+SET)|(ON\\s+DUPLICATE\\s+KEY\\s+UPDATE)|(IN\\s+BOOLEAN\\s+MODE|IN\\s+NATURAL\\s+LANGUAGE\\s+MODE|WITH\\s+QUERY\\s+EXPANSION)|(AUTO_INCREMENT)|(IS|IS\\s+NULL)|(BETWEEN|NOT\\s+BETWEEN|IN|NOT\\s+IN)|(ANY|SOME)|(ALL)|(EXISTS|NOT\\s+EXISTS)|(WITH\\s+ROLLUP)|(SOUNDS\\s+LIKE)|(LIKE|NOT\\s+LIKE)|(NOT\\s+REGEXP|REGEXP)|(RLIKE)|(NOT|AND|OR|XOR)|(CASE)|(DIV)|(BINARY)|(CURRENT_DATE|CURRENT_TIME|CURRENT_TIMESTAMP|LOCALTIME|LOCALTIMESTAMP|UTC_DATE|UTC_TIME|UTC_TIMESTAMP)|(INTERVAL)|(ACCESSIBLE|ADD|ALTER|ANALYZE|AS|ASC|ASENSITIVE|BEFORE|BOTH|BY|CASCADE|CHANGE|CHARACTER|CHECK|CLOSE|COLLATE|COLUMN|CONDITION|CONSTRAINT|CONTINUE|CONVERT|CREATE|CROSS|CURSOR|DATABASE|DATABASES|DAY_HOUR|DAY_MICROSECOND|DAY_MINUTE|DAY_SECOND|DECLARE|DEFAULT|DELAYED|DESC|DETERMINISTIC|DISTINCT|DISTINCTROW|DROP|DUAL|EACH|ELSE|ENCLOSED|ESCAPED|EXIT|FALSE|FETCH|FLOAT4|FLOAT8|FOR|FORCE|FOREIGN|FROM|FULLTEXT|GROUP|HAVING|HIGH_PRIORITY|HOUR_MICROSECOND|HOUR_MINUTE|HOUR_SECOND|IGNORE|INDEX|INFILE|INNER|INOUT|INSENSITIVE|INT1|INT2|INT3|INT4|INT8|INTO|KEY|KEYS|LEADING|LEFT|LIMIT|LINEAR|LINES|LOAD|LOCK|LONG|LOW_PRIORITY|MASTER_SSL_VERIFY_SERVER_CERT|MATCH|MIDDLEINT|MINUTE_MICROSECOND|MINUTE_SECOND|MODIFIES|NATURAL|NO_WRITE_TO_BINLOG|NULL|OFFSET|ON|OPEN|OPTIMIZE|OPTION|OPTIONALLY|ORDER|OUT|OUTER|OUTFILE|PRECISION|PRIMARY|PROCEDURE|PURGE|RANGE|READ|READS|READ_WRITE|REFERENCES|RELEASE|RENAME|REQUIRE|RESTRICT|RETURN|RIGHT|SCHEMA|SCHEMAS|SECOND_MICROSECOND|SENSITIVE|SEPARATOR|SPATIAL|SPECIFIC|SQL|SQLEXCEPTION|SQLSTATE|SQLWARNING|SQL_BIG_RESULT|SQL_CALC_FOUND_ROWS|SQL_SMALL_RESULT|SSL|STARTING|STRAIGHT_JOIN|TABLE|TERMINATED|THEN|TO|TRAILING|TRIGGER|TRUE|UNDO|UNIQUE|UNLOCK|UNSIGNED|USAGE|USING|VALUES|VARCHARACTER|VARYING|WHEN|WHERE|WITH|WRITE|XOR|YEAR_MONTH|ZEROFILL))\\b(?!\\()|\\b(bit|tinyint|bool|boolean|smallint|mediumint|int|integer|bigint|float|double\\s+precision|double|real|decimal|dec|numeric|fixed|(date|datetime|timestamp|time|year)|(char|varchar|binary|varbinary|tinyblob|tinytext|blob|text|mediumblob|mediumtext|longblob|longtext|enum|set)|(geometry|point|linestring|polygon|multipoint|multilinestring|multipolygon|geometrycollection)|(mod)|(CURRENT_USER)|(InnoDB|MyISAM|MEMORY|CSV|ARCHIVE|BLACKHOLE|MERGE|FEDERATED)|(MRG_MyISAM)|(PARTITION\\s+BY\\s+RANGE)|(PARTITION\\s+BY\\s+LIST)|(PARTITION\\s+BY\\s+COLUMNS)|(PARTITION\\s+BY\\s+HASH)|(PARTITION\\s+BY\\s+LINEAR\\s+HASH)|(PARTITION\\s+BY(?:\\s+LINEAR)?\\s+KEY))\\b|\\b(coalesce|greatest|isnull|interval|least|(if|ifnull|nullif)|(ascii|bin|bit_length|char|char_length|character_length|concat|concat_ws|conv|elt|export_set|field|find_in_set|format|hex|insert|instr|lcase|left|length|load_file|locate|lower|lpad|ltrim|make_set|mid|oct|octet_length|ord|position|quote|repeat|replace|reverse|right|rpad|rtrim|soundex|sounds_like|space|substr|substring|substring_index|trim|ucase|unhex|upper)|(strcmp)|(abs|acos|asin|atan|atan2|ceil|ceiling|cos|cot|crc32|degrees|exp|floor|ln|log|log2|log10|pi|pow|power|radians|rand|round|sign|sin|sqrt|tan|truncate)|(adddate|addtime|convert_tz|curdate|curtime|date|datediff|date_add|date_format|date_sub|day|dayname|dayofmonth|dayofweek|dayofyear|extract|from_days|from_unixtime|get_format|hour|last_day|makedate|maketime|microsecond|minute|month|monthname|now|period_add|period_diff|quarter|second|sec_to_time|str_to_date|subdate|subtime|sysdate|time|timediff|timestamp|timestampadd|timestampdiff|time_format|time_to_sec|to_days|to_seconds|unix_timestamp|week|weekday|weekofyear|year|yearweek)|(cast|convert)|(extractvalue|updatexml)|(bit_count)|(aes_encrypt|aes_decrypt|compress|decode|encode|des_decrypt|des_encrypt|encrypt|md5|old_password|password|sha|sha1|uncompress|uncompressed_length)|(benchmark|charset|coercibility|collation|connection_id|database|found_rows|last_insert_id|row_count|schema|session_user|system_user|user|version)|(default|get_lock|inet_aton|inet_ntoa|is_free_lock|is_used_lock|master_pos_wait|name_const|release_lock|sleep|uuid|uuid_short|values)|(avg|bit_and|bit_or|bit_xor|count|count_distinct|group_concat|min|max|std|stddev|stddev_pop|stddev_samp|sum|var_pop|var_samp|variance)|(asbinary|aswkb)|(astext|aswkt)|(mbrcontains|mbrdisjoint|mbrequal|mbrintersects|mbroverlaps|mbrtouches|mbrwithin|contains|crosses|disjoint|equals|intersects|overlaps|touches|within)|(buffer|convexhull|difference|intersection|symdifference)|(dimension|envelope|geometrytype|srid|boundary|isempty|issimple|x|y|endpoint|glength|numpoints|pointn|startpoint|isring|isclosed|area|exteriorring|interiorringn|numinteriorrings|centroid|geometryn|numgeometries)|(geomcollfromtext|geomfromtext|linefromtext|mlinefromtext|mpointfromtext|mpolyfromtext|pointfromtext|polyfromtext|bdmpolyfromtext|bdpolyfromtext|geomcollfromwkb|geomfromwkb|linefromwkb|mlinefromwkb|mpointfromwkb|mpolyfromwkb|pointfromwkb|polyfromwkb|bdmpolyfromwkb|bdpolyfromwkb|geometrycollection|linestring|multilinestring|multipoint|multipolygon|point|polygon)|(row)|(match|against))(\\s*\\(|\$)/gi; // collisions: char, set, union(), allow parenthesis - IN, ANY, ALL, SOME, NOT, AND, OR, XOR\njush.links2.sqlset = /(\\b)(ignore_builtin_innodb|innodb_adaptive_hash_index|innodb_additional_mem_pool_size|innodb_autoextend_increment|innodb_autoinc_lock_mode|innodb_buffer_pool_awe_mem_mb|innodb_buffer_pool_size|innodb_commit_concurrency|innodb_concurrency_tickets|innodb_data_file_path|innodb_data_home_dir|innodb_doublewrite|innodb_fast_shutdown|innodb_file_io_threads|innodb_file_per_table|innodb_flush_log_at_trx_commit|innodb_flush_method|innodb_force_recovery|innodb_checksums|innodb_lock_wait_timeout|innodb_locks_unsafe_for_binlog|innodb_log_arch_dir|innodb_log_archive|innodb_log_buffer_size|innodb_log_file_size|innodb_log_files_in_group|innodb_log_group_home_dir|innodb_max_dirty_pages_pct|innodb_max_purge_lag|innodb_mirrored_log_groups|innodb_open_files|innodb_rollback_on_timeout|innodb_stats_on_metadata|innodb_support_xa|innodb_sync_spin_loops|innodb_table_locks|innodb_thread_concurrency|innodb_thread_sleep_delay|innodb_use_legacy_cardinality_algorithm|(ndb[-_]batch[-_]size)|(ndb[-_]log[-_]update[-_]as[-_]write|ndb_log_updated_only)|(ndb_log_orig)|(slave[-_]allow[-_]batching)|(have_ndbcluster|multi_range_count|ndb_autoincrement_prefetch_sz|ndb_cache_check_time|ndb_extra_logging|ndb_force_send|ndb_use_copying_alter_table|ndb_use_exact_count|ndb_wait_connected)|(log[-_]bin[-_]trust[-_]function[-_]creators|log[-_]bin)|(binlog_cache_size|max_binlog_cache_size|max_binlog_size|sync_binlog)|(auto_increment_increment|auto_increment_offset)|(ndb_log_empty_epochs)|(log[-_]slave[-_]updates|report[-_]host|report[-_]password|report[-_]port|report[-_]user|slave[-_]net[-_]timeout|slave[-_]skip[-_]errors)|(init_slave|rpl_recovery_rank|slave_compressed_protocol|slave_exec_mode|slave_transaction_retries|sql_slave_skip_counter)|(master[-_]bind|slave[-_]load[-_]tmpdir|server[-_]id)|(sql_big_tables)|(basedir|big[-_]tables|binlog[-_]format|collation[-_]server|datadir|debug|delay[-_]key[-_]write|engine[-_]condition[-_]pushdown|event[-_]scheduler|general[-_]log|character[-_]set[-_]filesystem|character[-_]set[-_]server|character[-_]sets[-_]dir|init[-_]file|language|large[-_]pages|log[-_]error|log[-_]output|log[-_]queries[-_]not[-_]using[-_]indexes|log[-_]slow[-_]queries|log[-_]warnings|log|low[-_]priority[-_]updates|memlock|min[-_]examined[-_]row[-_]limit|old[-_]passwords|open[-_]files[-_]limit|pid[-_]file|port|safe[-_]show[-_]database|secure[-_]auth|secure[-_]file[-_]priv|skip[-_]external[-_]locking|skip[-_]networking|skip[-_]show[-_]database|slow[-_]query[-_]log|socket|sql[-_]mode|tmpdir|version)|(autocommit|error_count|foreign_key_checks|identity|insert_id|last_insert_id|profiling|profiling_history_size|rand_seed1|rand_seed2|sql_auto_is_null|sql_big_selects|sql_buffer_result|sql_log_bin|sql_log_off|sql_log_update|sql_notes|sql_quote_show_create|sql_safe_updates|sql_warnings|timestamp|unique_checks|warning_count)|(sql_low_priority_updates)|(sql_max_join_size)|(automatic_sp_privileges|back_log|bulk_insert_buffer_size|collation_connection|collation_database|completion_type|concurrent_insert|connect_timeout|date_format|datetime_format|default_week_format|delayed_insert_limit|delayed_insert_timeout|delayed_queue_size|div_precision_increment|expire_logs_days|flush|flush_time|ft_boolean_syntax|ft_max_word_len|ft_min_word_len|ft_query_expansion_limit|ft_stopword_file|general_log_file|group_concat_max_len|have_archive|have_blackhole_engine|have_compress|have_crypt|have_csv|have_dynamic_loading|have_example_engine|have_federated_engine|have_geometry|have_innodb|have_isam|have_merge_engine|have_openssl|have_partitioning|have_query_cache|have_raid|have_row_based_replication|have_rtree_keys|have_ssl|have_symlink|hostname|character_set_client|character_set_connection|character_set_database|character_set_results|character_set_system|init_connect|interactive_timeout|join_buffer_size|keep_files_on_create|key_buffer_size|key_cache_age_threshold|key_cache_block_size|key_cache_division_limit|large_page_size|lc_time_names|license|local_infile|locked_in_memory|log_bin|long_query_time|lower_case_file_system|lower_case_table_names|max_allowed_packet|max_connect_errors|max_connections|max_delayed_threads|max_error_count|max_heap_table_size|max_insert_delayed_threads|max_join_size|max_length_for_sort_data|max_prepared_stmt_count|max_relay_log_size|max_seeks_for_key|max_sort_length|max_sp_recursion_depth|max_tmp_tables|max_user_connections|max_write_lock_count|myisam_data_pointer_size|myisam_max_sort_file_size|myisam_recover_options|myisam_repair_threads|myisam_sort_buffer_size|myisam_stats_method|myisam_use_mmap|named_pipe|net_buffer_length|net_read_timeout|net_retry_count|net_write_timeout|new|old|optimizer_prune_level|optimizer_search_depth|optimizer_switch|plugin_dir|preload_buffer_size|prepared_stmt_count|protocol_version|pseudo_thread_id|query_alloc_block_size|query_cache_limit|query_cache_min_res_unit|query_cache_size|query_cache_type|query_cache_wlock_invalidate|query_prealloc_size|range_alloc_block_size|read_buffer_size|read_only|read_rnd_buffer_size|relay_log_purge|relay_log_space_limit|shared_memory|shared_memory_base_name|slow_launch_time|slow_query_log_file|sort_buffer_size|sql_select_limit|storage_engine|sync_frm|system_time_zone|table_cache|table_definition_cache|table_lock_wait_timeout|table_open_cache|table_type|thread_cache_size|thread_concurrency|thread_handling|thread_stack|time_format|time_zone|timed_mutexes|tmp_table_size|transaction_alloc_block_size|transaction_prealloc_size|tx_isolation|updatable_views_with_limit|version_comment|version_compile_machine|version_compile_os|wait_timeout)|(ssl[-_]ca|ssl[-_]capath|ssl[-_]cert|ssl[-_]cipher|ssl[-_]key))((?!-)\\b)/gi;\njush.links2.sqlstatus = /()(Com_.+|(.+))()/gi;\n";
```

### ⚫ XSS — `adminer.php:1479` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -1479 +1479 @@
+	// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 	echo "/** JUSH - JavaScript Syntax Highlighter\n* @link https://jush.sourceforge.io/\n* @author Jakub Vrana, https://www.vrana.cz\n* @copyright 2007 Jakub Vrana\n* @license https://www.apache.org/licenses/LICENSE-2.0 Apache License, Version 2.0\n*/\n\n/* Limitations:\n<style> and <script> supposes CDATA or HTML comments\nunnecessary escaping (e.g. echo \"\\'\" or ='&quot;') is removed\n*/\n\nvar jush = {\n\tcreate_links: true, // string for extra <a> parameters, e.g. 'target=\"_blank\"'\n\ttimeout: 1000, // milliseconds\n\tcustom_links: { }, // { state: { url: regexp } }, for example { php : { 'doc/\$&.html': /\\b(getData|setData)\\b/g } }\n\tapi: { }, // { state: { function: description } }, for example { php: { array: 'Create an array' } }\n\n\tphp: /<\\?(?!xml)(?:php)?|<script\\s+language\\s*=\\s*(?:\"php\"|'php'|php)\\s*>/i, // asp_tags=0, short_open_tag=1\n\tnum: /(?:0x[0-9a-f]+)|(?:\\b[0-9]+\\.?[0-9]*|\\.[0-9]+)(?:e[+-]?[0-9]+)?/i,\n\n\tregexps: undefined,\n\tsubpatterns: { },\n\n\t/** Link stylesheet\n\t* @param string\n\t* @param [string]\n\t*/\n\tstyle: function (href, media) {\n\t\tvar link = document.createElement('link');\n\t\tlink.rel = 'stylesheet';\n\t\tif (media) {\n\t\t\tlink.media = media;\n\t\t}\n\t\tlink.href = href;\n\t\tdocument.getElementsByTagName('head')[0].appendChild(link);\n\t},\n\n\t/** Highlight text\n\t* @param string\n\t* @param string\n\t* @return string\n\t*/\n\thighlight: function (language, text) {\n\t\tthis.last_tag = '';\n\t\tthis.last_class = '';\n\t\treturn '<span class=\"jush\">' + this.highlight_states([ language ], text.replace(/\\r\\n?/g, '\\n'), !/^(htm|tag|xml|txt)\$/.test(language))[0] + '</span>';\n\t},\n\n\t/** Highlight html\n\t* @param string\n\t* @param string\n\t* @return string\n\t*/\n\thighlight_html: function (language, html) {\n\t\tvar original = html.replace(/<br(\\s+[^>]*)?>/gi, '\\n');\n\t\tvar highlighted = jush.highlight(language, jush.html_entity_decode(original.replace(/<[^>]*>/g, '')));\n\n\t\tvar inject = { };\n\t\tvar pos = 0;\n\t\tvar last_offset = 0;\n\t\toriginal.replace(/(&[^;]+;)|(?:<[^>]+>)+/g, function (str, entity, offset) {\n\t\t\tpos += (offset - last_offset) + (entity ? 1 : 0);\n\t\t\tif (!entity) {\n\t\t\t\tinject[pos] = str;\n\t\t\t}\n\t\t\tlast_offset = offset + str.length;\n\t\t});\n\n\t\tpos = 0;\n\t\thighlighted = highlighted.replace(/([^&<]*)(?:(&[^;]+;)|(?:<[^>]+>)+|\$)/g, function (str, text, entity) {\n\t\t\tfor (var i = text.length; i >= 0; i--) {\n\t\t\t\tif (inject[pos + i]) {\n\t\t\t\t\tstr = str.substr(0, i) + inject[pos + i] + str.substr(i);\n\t\t\t\t\tdelete inject[pos + i];\n\t\t\t\t}\n\t\t\t}\n\t\t\tpos += text.length + (entity ? 1 : 0);\n\t\t\treturn str;\n\t\t});\n\t\treturn highlighted;\n\t},\n\n\t/** Highlight text in tags\n\t* @param mixed tag name or array of HTMLElement\n\t* @param number number of spaces for tab, 0 for tab itself, defaults to 4\n\t*/\n\thighlight_tag: function (tag, tab_width) {\n\t\tvar pre = (typeof tag == 'string' ? document.getElementsByTagName(tag) : tag);\n\t\tvar tab = '';\n\t\tfor (var i = (tab_width !== undefined ? tab_width : 4); i--; ) {\n\t\t\ttab += ' ';\n\t\t}\n\t\tvar i = 0;\n\t\tvar highlight = function () {\n\t\t\tvar start = new Date();\n\t\t\twhile (i < pre.length) {\n\t\t\t\tvar match = /(^|\\s)(?:jush|language(?=-\\S))(\$|\\s|-(\\S+))/.exec(pre[i].className); // https://www.w3.org/TR/html5/text-level-semantics.html#the-code-element\n\t\t\t\tif (match) {\n\t\t\t\t\tvar language = match[3] ? match[3] : 'htm';\n\t\t\t\t\tpre[i].innerHTML = '<span class=\"jush\"><span class=\"jush-' + language + '\">' + jush.highlight_html(language, pre[i].innerHTML.replace(/\\t/g, tab.length ? tab : '\\t')) + '</span></span>'; // span - enable style for class=\"language-\"\n\t\t\t\t}\n\t\t\t\ti++;\n\t\t\t\tif (jush.timeout && window.setTimeout && (new Date() - start) > jush.timeout) {\n\t\t\t\t\twindow.setTimeout(highlight, 100);\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\t}\n\t\t};\n\t\thighlight();\n\t},\n\n\tlink_manual: function (language, text) {\n\t\tvar code = document.createElement('code');\n\t\tcode.innerHTML = this.highlight(language, text);\n\t\tvar as = code.getElementsByTagName('a');\n\t\tfor (var i = 0; i < as.length; i++) {\n\t\t\tif (as[i].href) {\n\t\t\t\treturn as[i].href;\n\t\t\t}\n\t\t}\n\t\treturn '';\n\t},\n\n\tcreate_link: function (link, s, attrs) {\n\t\treturn '<a'\n\t\t\t+ (this.create_links && link ? ' href=\"' + link + '\" class=\"jush-help\"' : '')\n\t\t\t+ (typeof this.create_links == 'string' ? ' ' + this.create_links.replace(/^\\s+/, '') : '')\n\t\t\t+ (attrs || '')\n\t\t\t+ '>' + s + '</a>'\n\t\t;\n\t},\n\n\tkeywords_links: function (state, s) {\n\t\tif (/^js(_write|_code)+\$/.test(state)) {\n\t\t\tstate = 'js';\n\t\t}\n\t\tif (/^(php_quo_var|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state)) {\n\t\t\tstate = 'php2';\n\t\t}\n\t\tif (state == 'sql_code') {\n\t\t\tstate = 'sql';\n\t\t}\n\t\tif (this.links2 && this.links2[state]) {\n\t\t\tvar url = this.urls[state];\n\t\t\tvar links2 = this.links2[state];\n\t\t\ts = s.replace(links2, function (str, match1) {\n\t\t\t\tfor (var i=arguments.length - 4; i > 1; i--) {\n\t\t\t\t\tif (arguments[i]) {\n\t\t\t\t\t\tvar link = (/^https?:/.test(url[i-1]) || !url[i-1] ? url[i-1] : url[0].replace(/\\\$key/g, url[i-1]));\n\t\t\t\t\t\tswitch (state) {\n\t\t\t\t\t\t\tcase 'php': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'php_new': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()).replace(/\\\\/g, '-'); break; // toLowerCase() - case sensitive after #\n\t\t\t\t\t\t\tcase 'phpini': link = link.replace(/\\\$1/g, (/^suhosin\\./.test(arguments[i])) ? arguments[i] : arguments[i].toLowerCase().replace(/_/g, '-')); break;\n\t\t\t\t\t\t\tcase 'php_doc': link = link.replace(/\\\$1/g, arguments[i].replace(/^\\W+/, '')); break;\n\t\t\t\t\t\t\tcase 'js_doc': link = link.replace(/\\\$1/g, arguments[i].replace(/^\\W*(.)/, function (match, p1) { return p1.toUpperCase(); })); break;\n\t\t\t\t\t\t\tcase 'http': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sql': link = link.replace(/\\\$1/g, arguments[i].replace(/\\b(ALTER|CREATE|DROP|RENAME|SHOW)\\s+SCHEMA\\b/, '\$1 DATABASE').toLowerCase().replace(/\\s+|_/g, '-')); break;\n\t\t\t\t\t\t\tcase 'sqlset': link = link.replace(/\\\$1/g, (links2.test(arguments[i].replace(/_/g, '-')) ? arguments[i].replace(/_/g, '-') : arguments[i]).toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sqlstatus': link = link.replace(/\\\$1/g, (/mariadb/.test(url[0]) ? arguments[i].toLowerCase() : arguments[i])); break;\n\t\t\t\t\t\t\tcase 'sqlite': link = link.replace(/\\\$1/g, arguments[i].toLowerCase().replace(/\\s+/g, '')); break;\n\t\t\t\t\t\t\tcase 'sqliteset': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'sqlitestatus': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'pgsql': link = link.replace(/\\\$1/g, arguments[i].toLowerCase().replace(/\\s+/g, (i == 1 ? '-' : ''))); break;\n\t\t\t\t\t\t\tcase 'pgsqlset': link = link.replace(/\\\$1/g, arguments[i].replace(/_/g, '-').toUpperCase()); break;\n\t\t\t\t\t\t\tcase 'cnf': link = link.replace(/\\\$1/g, arguments[i].toLowerCase()); break;\n\t\t\t\t\t\t\tcase 'js': link = link.replace(/\\\$1/g, arguments[i].replace(/\\./g, '/')); break;\n\t\t\t\t\t\t\tdefault: link = link.replace(/\\\$1/g, arguments[i]).replace(/\\\\/g, '-');\n\t\t\t\t\t\t}\n\t\t\t\t\t\tvar title = '';\n\t\t\t\t\t\tif (jush.api[state]) {\n\t\t\t\t\t\t\ttitle = jush.api[state][(state == 'js' ? arguments[i] : arguments[i].toLowerCase())];\n\t\t\t\t\t\t}\n\t\t\t\t\t\treturn (match1 ? match1 : '') + jush.create_link(link, arguments[i], (title ? ' title=\"' + jush.htmlspecialchars_quo(title) + '\"' : '')) + (arguments[arguments.length - 3] ? arguments[arguments.length - 3] : '');\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t});\n\t\t}\n\t\tif (this.custom_links[state]) {\n\t\t\tif (Array.isArray(this.custom_links[state])) { // backwards compatibility\n\t\t\t\tvar url = this.custom_links[state][0];\n\t\t\t\tvar re = this.custom_links[state][1];\n\t\t\t\tthis.custom_links[state] = {};\n\t\t\t\tthis.custom_links[state][url] = re;\n\t\t\t}\n\t\t\tfor (var url in this.custom_links[state]) {\n\t\t\t\ts = s.replace(this.custom_links[state][url], function (str) {\n\t\t\t\t\tvar offset = arguments[arguments.length - 2];\n\t\t\t\t\tif (/<[^>]*\$/.test(s.substr(0, offset)) || /^[^<]*<\\/a>/.test(s.substr(offset))) {\n\t\t\t\t\t\treturn str; // don't create links inside tags\n\t\t\t\t\t}\n\t\t\t\t\treturn '<a href=\"' + jush.htmlspecialchars_quo(url.replace('\$&', encodeURIComponent(str))) + '\" class=\"jush-custom\">' + str + '</a>' // not create_link() - ignores create_links\n\t\t\t\t});\n\t\t\t}\n\t\t}\n\t\treturn s;\n\t},\n\n\tbuild_regexp: function (key, tr1) {\n\t\tvar re = [ ];\n\t\tsubpatterns = [ '' ];\n\t\tfor (var k in tr1) {\n\t\t\tvar in_bra = false;\n\t\t\tsubpatterns.push(k);\n\t\t\tvar s = tr1[k].source.replace(/\\\\.|\\((?!\\?)|\\[|]|([a-z])(?:-([a-z]))?/gi, function (str, match1, match2) {\n\t\t\t\t// count capturing subpatterns\n\t\t\t\tif (str == (in_bra ? ']' : '[')) {\n\t\t\t\t\tin_bra = !in_bra;\n\t\t\t\t}\n\t\t\t\tif (str == '(') {\n\t\t\t\t\tsubpatterns.push(k);\n\t\t\t\t}\n\t\t\t\tif (match1 && tr1[k].ignoreCase) {\n\t\t\t\t\tif (in_bra) {\n\t\t\t\t\t\treturn str.toLowerCase() + str.toUpperCase();\n\t\t\t\t\t}\n\t\t\t\t\treturn '[' + match1.toLowerCase() + match1.toUpperCase() + ']' + (match2 ? '-[' + match2.toLowerCase() + match2.toUpperCase() + ']' : '');\n\t\t\t\t}\n\t\t\t\treturn str;\n\t\t\t});\n\t\t\tre.push('(' + s + ')');\n\t\t}\n\t\tthis.subpatterns[key] = subpatterns;\n\t\tthis.regexps[key] = new RegExp(re.join('|'), 'g');\n\t},\n\n\thighlight_states: function (states, text, in_php, escape) {\n\t\tif (!this.regexps) {\n\t\t\tthis.regexps = { };\n\t\t\tfor (var key in this.tr) {\n\t\t\t\tthis.build_regexp(key, this.tr[key]);\n\t\t\t}\n\t\t} else {\n\t\t\tfor (var key in this.tr) {\n\t\t\t\tthis.regexps[key].lastIndex = 0;\n\t\t\t}\n\t\t}\n\t\tvar state = states[states.length - 1];\n\t\tif (!this.tr[state]) {\n\t\t\treturn [ this.htmlspecialchars(text), states ];\n\t\t}\n\t\tvar ret = [ ]; // return\n\t\tfor (var i=1; i < states.length; i++) {\n\t\t\tret.push('<span class=\"jush-' + states[i] + '\">');\n\t\t}\n\t\tvar match;\n\t\tvar child_states = [ ];\n\t\tvar s_states;\n\t\tvar start = 0;\n\t\twhile (start < text.length && (match = this.regexps[state].exec(text))) {\n\t\t\tif (states[0] != 'htm' && /^<\\/(script|style)>\$/i.test(match[0])) {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\tvar key, m = [ ];\n\t\t\tfor (var i = match.length; i--; ) {\n\t\t\t\tif (match[i] || !match[0].length) { // WScript returns empty string even for non matched subexpressions\n\t\t\t\t\tkey = this.subpatterns[state][i];\n\t\t\t\t\twhile (this.subpatterns[state][i - 1] == key) {\n\t\t\t\t\t\ti--;\n\t\t\t\t\t}\n\t\t\t\t\twhile (this.subpatterns[state][i] == key) {\n\t\t\t\t\t\tm.push(match[i]);\n\t\t\t\t\t\ti++;\n\t\t\t\t\t}\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\t}\n\t\t\tif (!key) {\n\t\t\t\treturn [ 'regexp not found', [ ] ];\n\t\t\t}\n\n\t\t\tif (in_php && key == 'php') {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\t//~ console.log(states + ' (' + key + '): ' + text.substring(start).replace(/\\n/g, '\\\\n'));\n\t\t\tvar out = (key.charAt(0) == '_');\n\t\t\tvar division = match.index + (key == 'php_halt2' ? match[0].length : 0);\n\t\t\tvar s = text.substring(start, division);\n\n\t\t\t// highlight children\n\t\t\tvar prev_state = states[states.length - 2];\n\t\t\tif (/^(att_quo|att_apo|att_val)\$/.test(state) && (/^(att_js|att_css|att_http)\$/.test(prev_state) || /^\\s*javascript:/i.test(s))) { // javascript: - easy but without own state //! should be checked only in %URI;\n\t\t\t\tchild_states.unshift(prev_state == 'att_css' ? 'css_pro' : (prev_state == 'att_http' ? 'http' : 'js'));\n\t\t\t\ts_states = this.highlight_states(child_states, this.html_entity_decode(s), true, (state == 'att_apo' ? this.htmlspecialchars_apo : (state == 'att_quo' ? this.htmlspecialchars_quo : this.htmlspecialchars_quo_apo)));\n\t\t\t} else if (state == 'css_js' || state == 'cnf_http' || state == 'cnf_phpini' || state == 'sql_sqlset' || state == 'sqlite_sqliteset' || state == 'pgsql_pgsqlset') {\n\t\t\t\tchild_states.unshift(state.replace(/^[^_]+_/, ''));\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'php_quo' || state == 'php_apo') && /^(php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_phpini|php_http|php_mail)\$/.test(prev_state)) {\n\t\t\t\tchild_states.unshift(prev_state.substr(4));\n\t\t\t\ts_states = this.highlight_states(child_states, this.stripslashes(s), true, (state == 'php_apo' ? this.addslashes_apo : this.addslashes_quo));\n\t\t\t} else if (key == 'php_halt2') {\n\t\t\t\tchild_states.unshift('htm');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'apo' || state == 'quo') && prev_state == 'js_write_code') {\n\t\t\t\tchild_states.unshift('htm');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if ((state == 'apo' || state == 'quo') && prev_state == 'js_http_code') {\n\t\t\t\tchild_states.unshift('http');\n\t\t\t\ts_states = this.highlight_states(child_states, s, true);\n\t\t\t} else if (((state == 'php_quo' || state == 'php_apo') && prev_state == 'php_echo') || (state == 'php_eot2' && states[states.length - 3] == 'php_echo')) {\n\t\t\t\tvar i;\n\t\t\t\tfor (i=states.length; i--; ) {\n\t\t\t\t\tprev_state = states[i];\n\t\t\t\t\tif (prev_state.substring(0, 3) != 'php' && prev_state != 'att_quo' && prev_state != 'att_apo' && prev_state != 'att_val') {\n\t\t\t\t\t\tbreak;\n\t\t\t\t\t}\n\t\t\t\t\tprev_state = '';\n\t\t\t\t}\n\t\t\t\tvar f = (state == 'php_eot2' ? this.addslashes : (state == 'php_apo' ? this.addslashes_apo : this.addslashes_quo));\n\t\t\t\ts = this.stripslashes(s);\n\t\t\t\tif (/^(att_js|att_css|att_http)\$/.test(prev_state)) {\n\t\t\t\t\tvar g = (states[i+1] == 'att_quo' ? this.htmlspecialchars_quo : (states[i+1] == 'att_apo' ? this.htmlspecialchars_apo : this.htmlspecialchars_quo_apo));\n\t\t\t\t\tchild_states.unshift(prev_state == 'att_js' ? 'js' : prev_state.substr(4));\n\t\t\t\t\ts_states = this.highlight_states(child_states, this.html_entity_decode(s), true, function (string) { return f(g(string)); });\n\t\t\t\t} else if (prev_state && child_states) {\n\t\t\t\t\tchild_states.unshift(prev_state);\n\t\t\t\t\ts_states = this.highlight_states(child_states, s, true, f);\n\t\t\t\t} else {\n\t\t\t\t\ts = this.htmlspecialchars(s);\n\t\t\t\t\ts_states = [ (escape ? escape(s) : s), (!out || !/^(att_js|att_css|att_http|css_js|js_write_code|js_http_code|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state) ? child_states : [ ]) ];\n\t\t\t\t}\n\t\t\t} else {\n\t\t\t\ts = this.htmlspecialchars(s);\n\t\t\t\ts_states = [ (escape ? escape(s) : s), (!out || !/^(att_js|att_css|att_http|css_js|js_write_code|js_http_code|php_php|php_sql|php_sqlite|php_pgsql|php_mssql|php_oracle|php_echo|php_phpini|php_http|php_mail)\$/.test(state) ? child_states : [ ]) ]; // reset child states when leaving construct\n\t\t\t}\n\t\t\ts = s_states[0];\n\t\t\tchild_states = s_states[1];\n\t\t\ts = this.keywords_links(state, s);\n\t\t\tret.push(s);\n\n\t\t\ts = text.substring(division, match.index + match[0].length);\n\t\t\ts = (m.length < 3 ? (s ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(s) : s) + '</span>' : '') : (m[1] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[1]) : m[1]) + '</span>' : '') + this.htmlspecialchars(escape ? escape(m[2]) : m[2]) + (m[3] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[3]) : m[3]) + '</span>' : ''));\n\t\t\tif (!out) {\n\t\t\t\tif (this.links && this.links[key] && m[2]) {\n\t\t\t\t\tif (/^tag/.test(key)) {\n\t\t\t\t\t\tthis.last_tag = m[2].toLowerCase();\n\t\t\t\t\t}\n\t\t\t\t\tvar link = m[2].toLowerCase();\n\t\t\t\t\tvar k_link = '';\n\t\t\t\t\tfor (var k in this.links[key]) {\n\t\t\t\t\t\tvar m2 = this.links[key][k].exec(m[2]);\n\t\t\t\t\t\tif (m2) {\n\t\t\t\t\t\t\tif (m2[1]) {\n\t\t\t\t\t\t\t\tlink = m2[1].toLowerCase().replace(/\\\\/g, '-'); // \\ is PHP namespace;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t\tk_link = k;\n\t\t\t\t\t\t\tif (key != 'att') {\n\t\t\t\t\t\t\t\tbreak;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t\tif (key == 'php_met') {\n\t\t\t\t\t\tthis.last_class = (k_link && !/^(self|parent|static|dir)\$/i.test(link) ? link : '');\n\t\t\t\t\t}\n\t\t\t\t\tif (k_link) {\n\t\t\t\t\t\ts = (m[1] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[1]) : m[1]) + '</span>' : '');\n\t\t\t\t\t\ts += this.create_link(\n\t\t\t\t\t\t\t(/^https?:/.test(k_link) ? k_link : this.urls[key].replace(/\\\$key/, k_link))\n\t\t\t\t\t\t\t\t.replace(/\\\$val/, (/^https?:/.test(k_link) ? link.toLowerCase() : link))\n\t\t\t\t\t\t\t\t.replace(/\\\$tag/, this.last_tag),\n\t\t\t\t\t\t\tthis.htmlspecialchars(escape ? escape(m[2]) : m[2])); //! use jush.api\n\t\t\t\t\t\ts += (m[3] ? '<span class=\"jush-op\">' + this.htmlspecialchars(escape ? escape(m[3]) : m[3]) + '</span>' : '');\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t\tret.push('<span class=\"jush-' + key + '\">', s);\n\t\t\t\tstates.push(key);\n\t\t\t\tif (state == 'php_eot') {\n\t\t\t\t\tthis.tr.php_eot2._2 = new RegExp('(\\n)(' + match[1] + ')(;?\\n)');\n\t\t\t\t\tthis.build_regexp('php_eot2', (match[2] == \"'\" ? { _2: this.tr.php_eot2._2 } : this.tr.php_eot2));\n\t\t\t\t} else if (state == 'pgsql_eot') {\n\t\t\t\t\tthis.tr.pgsql_eot2._2 = new RegExp('\\\\\$' + match[0].replace(/\\\$/, '\\\\\$'));\n\t\t\t\t\tthis.build_regexp('pgsql_eot2', this.tr.pgsql_eot2);\n\t\t\t\t}\n\t\t\t} else {\n\t\t\t\tif (state == 'php_met' && this.last_class) {\n\t\t\t\t\tvar title = (jush.api['php2'] ? jush.api['php2'][(this.last_class + '::' + s).toLowerCase()] : '');\n\t\t\t\t\ts = this.create_link(this.urls[state].replace(/\\\$key/, this.last_class) + '.' + s.toLowerCase(), s, (title ? ' title=\"' + this.htmlspecialchars_quo(title) + '\"' : ''));\n\t\t\t\t}\n\t\t\t\tret.push(s);\n\t\t\t\tfor (var i = Math.min(states.length, +key.substr(1)); i--; ) {\n\t\t\t\t\tret.push('</span>');\n\t\t\t\t\tstates.pop();\n\t\t\t\t}\n\t\t\t}\n\t\t\tstart = match.index + match[0].length;\n\t\t\tif (!states.length) { // out of states\n\t\t\t\tbreak;\n\t\t\t}\n\t\t\tstate = states[states.length - 1];\n\t\t\tthis.regexps[state].lastIndex = start;\n\t\t}\n\t\tret.push(this.keywords_links(state, this.htmlspecialchars(text.substring(start))));\n\t\tfor (var i=1; i < states.length; i++) {\n\t\t\tret.push('</span>');\n\t\t}\n\t\tstates.shift();\n\t\treturn [ ret.join(''), states ];\n\t},\n\n\t/** Replace <&> by HTML entities\n\t* @param string\n\t* @return string\n\t*/\n\thtmlspecialchars: function (string) {\n\t\treturn string.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');\n\t},\n\n\thtmlspecialchars_quo: function (string) {\n\t\treturn jush.htmlspecialchars(string).replace(/\"/g, '&quot;'); // jush - this.htmlspecialchars_quo is passed as reference\n\t},\n\n\thtmlspecialchars_apo: function (string) {\n\t\treturn jush.htmlspecialchars(string).replace(/'/g, '&#39;');\n\t},\n\n\thtmlspecialchars_quo_apo: function (string) {\n\t\treturn jush.htmlspecialchars_quo(string).replace(/'/g, '&#39;');\n\t},\n\n\t/** Decode HTML entities\n\t* @param string\n\t* @return string\n\t*/\n\thtml_entity_decode: function (string) {\n\t\treturn string.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '\"').replace(/&nbsp;/g, '\\u00A0').replace(/&#(?:([0-9]+)|x([0-9a-f]+));/gi, function (str, p1, p2) { //! named entities\n\t\t\treturn String.fromCharCode(p1 ? p1 : parseInt(p2, 16));\n\t\t}).replace(/&amp;/g, '&');\n\t},\n\n\t/** Add backslash before backslash\n\t* @param string\n\t* @return string\n\t*/\n\taddslashes: function (string) {\n\t\treturn string.replace(/\\\\/g, '\\\\\$&');\n\t},\n\n\taddslashes_apo: function (string) {\n\t\treturn string.replace(/[\\\\']/g, '\\\\\$&');\n\t},\n\n\taddslashes_quo: function (string) {\n\t\treturn string.replace(/[\\\\\"]/g, '\\\\\$&');\n\t},\n\n\t/** Remove backslash before \\\"'\n\t* @param string\n\t* @return string\n\t*/\n\tstripslashes: function (string) {\n\t\treturn string.replace(/\\\\([\\\\\"'])/g, '\$1');\n\t}\n};\n\n\n\njush.tr = { // transitions - key: go inside this state, _2: go outside 2 levels (number alone is put to the beginning in Chrome)\n\t// regular expressions matching empty string could be used only in the last key\n\tquo: { php: jush.php, esc: /\\\\/, _1: /\"/ },\n\tapo: { php: jush.php, esc: /\\\\/, _1: /'/ },\n\tcom: { php: jush.php, _1: /\\*\\// },\n\tcom_nest: { com_nest: /\\/\\*/, _1: /\\*\\// },\n\tphp: { _1: /\\?>/ }, // overwritten by jush-php.js\n\tesc: { _1: /./ }, //! php_quo allows [0-7]{1,3} and x[0-9A-Fa-f]{1,2}\n\tone: { _1: /(?=\\n)/ },\n\tnum: { _1: /()/ },\n\n\tsql_apo: { esc: /\\\\/, _0: /''/, _1: /'/ },\n\tsql_quo: { esc: /\\\\/, _0: /\"\"/, _1: /\"/ },\n\tsql_var: { _1: /(?=[^_.\$a-zA-Z0-9])/ },\n\tsqlite_apo: { _0: /''/, _1: /'/ },\n\tsqlite_quo: { _0: /\"\"/, _1: /\"/ },\n\tbac: { _1: /`/ },\n\tbra: { _1: /]/ }\n};\n\n// string: \$key stands for key in jush.links, \$val stands for found string\n// array: [0] is base, other elements correspond to () in jush.links2, \$key stands for text of selected element, \$1 stands for found string\njush.urls = { };\njush.links = { };\njush.links2 = { }; // first and last () is used as delimiter\n/** Get callback for autocompletition\n* @param string escaped empty identifier, e.g. `` for MySQL or [] for MS SQL\n* @param Object<string, Array<string>> keys are table names, values are lists of columns\n* @return Function see autocomplete()\n*/\njush.autocompleteSql = function (esc, tablesColumns) {\n\t/**\n\t* key: regular expression; ' ' will be expanded to '\\\\s+', '\\\\w' to esc[0]+'?\\\\w'+esc[1]+'?', '\$' will be appended\n\t* value: list of autocomplete words; '?' means to not use the word if it's already in the current query\n\t*/\n\tconst keywordsDefault = {\n\t\t'^': ['SELECT', 'INSERT INTO', 'UPDATE', 'DELETE FROM', 'EXPLAIN'],\n\t\t'^EXPLAIN ': ['SELECT'],\n\t\t'^INSERT ': ['IGNORE'],\n\t\t'^INSERT .+\\\\) ': ['?VALUES', 'ON DUPLICATE KEY UPDATE'],\n\t\t'^UPDATE \\\\w+ ': ['SET'],\n\t\t'^UPDATE \\\\w+ SET .+ ': ['?WHERE'],\n\t\t'^DELETE FROM \\\\w+ ': ['WHERE'],\n\t\t' JOIN \\\\w+(( AS)? (?!(ON|USING|AS) )\\\\w+)? ': ['ON', 'USING'],\n\t\t'\\\\bSELECT ': ['*', 'DISTINCT'],\n\t\t'\\\\bSELECT .+ ': ['?FROM'],\n\t\t'\\\\bSELECT (?!.* (WHERE|GROUP BY|HAVING|ORDER BY|LIMIT) ).+ FROM .+ ': ['INNER JOIN', 'LEFT JOIN', '?WHERE'],\n\t\t'\\\\bSELECT (?!.* (HAVING|ORDER BY|LIMIT|OFFSET) ).+ FROM .+ ': ['?GROUP BY'],\n\t\t'\\\\bSELECT (?!.* (ORDER BY|LIMIT|OFFSET) ).+ FROM .+ ': ['?HAVING'],\n\t\t'\\\\bSELECT (?!.* (LIMIT|OFFSET) ).+ FROM .+ ': ['?ORDER BY'], // this matches prefixes without LIMIT|OFFSET and offers ORDER BY if it's not already used in prefix or suffix\n\t\t'\\\\bSELECT (?!.* (OFFSET) ).+ FROM .+ ': ['?LIMIT', '?OFFSET'],\n\t\t' ORDER BY (?!.* (LIMIT|OFFSET) ).+ ': ['DESC'],\n\t};\n\t\n\t/** Get list of strings for autocompletion\n\t* @param string\n\t* @param string\n\t* @param string\n\t* @return Object<string, number> keys are words, values are offsets\n\t*/\n\tfunction autocomplete(state, before, after) {\n\t\tif (/^(one|com|sql_apo|sqlite_apo)\$/.test(state)) {\n\t\t\treturn {};\n\t\t}\n\t\tbefore = before\n\t\t\t.replace(/\\/\\*.*?\\*\\/|\\s--[^\\n]*|'[^']+'/s, '') // strip comments and strings\n\t\t\t.replace(/.*;/s, '') // strip previous query\n\t\t\t.trimStart()\n\t\t;\n\t\tafter = after.replace(/;.*/s, ''); // strip next query\n\t\tconst query = before + after;\n\t\tconst allTables = Object.keys(tablesColumns);\n\t\tconst usedTables = findTables(query); // tables used by the current query\n\t\tconst uniqueColumns = {};\n\t\tfor (const table of Object.values(usedTables)) {\n\t\t\tfor (const column of tablesColumns[table]) {\n\t\t\t\tuniqueColumns[column] = 0;\n\t\t\t}\n\t\t}\n\t\tconst columns = Object.keys(uniqueColumns);\n\t\tif (columns.length > 50) {\n\t\t\tcolumns.length = 0;\n\t\t}\n\t\tif (Object.keys(usedTables).length > 1) {\n\t\t\tfor (const alias in usedTables) {\n\t\t\t\tcolumns.push(alias + '.');\n\t\t\t}\n\t\t}\n\t\t\n\t\tconst preferred = {\n\t\t\t'\\\\b(FROM|INTO|^UPDATE|JOIN) ': allTables, // all tables including the current ones (self-join)\n\t\t\t'\\\\b(^INSERT|USING) [^(]*\\\\(([^)]+, )?': columns, // offer columns right after '(' or after ','\n\t\t\t'(^UPDATE .+ SET| DUPLICATE KEY UPDATE| BY) (.+, )?': columns,\n\t\t\t' (WHERE|HAVING|AND|OR|ON|=) ': columns,\n\t\t};\n\t\tkeywordsDefault['\\\\bSELECT( DISTINCT)? (?!.* FROM )(.+, )?'] = columns; // this is not in preferred because we prefer '*'\n\t\t\n\t\tconst context = before.replace(escRe('[\\\\w`]+\$'), ''); // in 'UPDATE tab.`co', context is 'UPDATE tab.'\n\t\tbefore = before.replace(escRe('.*[^\\\\w`]', 's'), ''); // in 'UPDATE tab.`co', before is '`co'\n\t\t\n\t\tconst thisColumns = []; // columns in the current table ('table.')\n\t\tconst match = context.match(escRe('`?(\\\\w+)`?\\\\.\$'));\n\t\tif (match) {\n\t\t\tlet table = match[1];\n\t\t\tif (!tablesColumns[table]) {\n\t\t\t\ttable = usedTables[table];\n\t\t\t}\n\t\t\tif (tablesColumns[table]) {\n\t\t\t\tthisColumns.push(...tablesColumns[table]);\n\t\t\t\tpreferred['\\\\.'] = thisColumns;\n\t\t\t}\n\t\t}\n\n\t\tif (query.includes(esc[0]) && !/^\\w/.test(before)) { // if there's any ` in the query, use ` everywhere unless the user starts typing letters\n\t\t\tallTables.forEach(addEsc);\n\t\t\tcolumns.forEach(addEsc);\n\t\t\tthisColumns.forEach(addEsc);\n\t\t}\n\t\t\n\t\tconst ac = {};\n\t\tfor (const keywords of [preferred, keywordsDefault]) {\n\t\t\tfor (const re in keywords) {\n\t\t\t\tif (context.match(escRe(re.replace(/ /g, '\\\\s+').replace(/\\\\w\\+/g, '`?\\\\w+`?') + '\$', 'is'))) {\n\t\t\t\t\tfor (let keyword of keywords[re]) {\n\t\t\t\t\t\tif (keyword[0] == '?') {\n\t\t\t\t\t\t\tkeyword = keyword.substring(1);\n\t\t\t\t\t\t\tif (query.match(new RegExp('\\\\s+' + keyword + '\\\\s+', 'i'))) {\n\t\t\t\t\t\t\t\tcontinue;\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t\tif (keyword.length > before.length && keyword.toUpperCase().startsWith(before.toUpperCase())) {\n\t\t\t\t\t\t\tconst isCol = (keywords[re] == columns || keywords[re] == thisColumns);\n\t\t\t\t\t\t\tac[keyword + (isCol ? '' : ' ')] = before.length;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t\t\n\t\treturn ac;\n\t}\n\t\n\tfunction addEsc(val, key, array) {\n\t\tarray[key] = esc[0] + val.replace(/\\.?\$/, esc[1] + '\$&');\n\t}\n\n\t/** Change odd ` to esc[0], even to esc[1] */\n\tfunction escRe(re, flags) {\n\t\tlet i = 0;\n\t\treturn new RegExp(re.replace(/`/g, () => (esc[0] == '[' ? '\\\\' : '') + esc[i++ % 2]), flags);\n\t}\n\n\t/** @return Object<string, string> key is alias, value is actual table */\n\tfunction findTables(query) {\n\t\tconst matches = query.matchAll(escRe('\\\\b(FROM|JOIN|INTO|UPDATE)\\\\s+(\\\\w+|`.+?`)((\\\\s+AS)?\\\\s+((?!(LEFT|INNER|JOIN|ON|USING|WHERE|GROUP|HAVING|ORDER|LIMIT)\\\\b)\\\\w+|`.+?`))?', 'gi')); //! handle `abc``def`\n\t\tconst result = {};\n\t\tfor (const match of matches) {\n\t\t\tconst table = match[2].replace(escRe('^`|`\$', 'g'), '');\n\t\t\tconst alias = (match[5] ? match[5].replace(escRe('^`|`\$', 'g'), '') : table);\n\t\t\tif (tablesColumns[table]) {\n\t\t\t\tresult[alias] = table;\n\t\t\t}\n\t\t}\n\t\tif (!Object.keys(result).length) {\n\t\t\tfor (const table in tablesColumns) {\n\t\t\t\tresult[table] = table;\n\t\t\t}\n\t\t}\n\t\treturn result;\n\t}\n\n\t// we open the autocomplete on word character, space, '(', '.' and '`'; textarea also triggers it on Backspace and Ctrl+Space\n\tautocomplete.openBy = escRe('^[\\\\w`(. ]\$'); //! ignore . in 1.23\n\n\treturn autocomplete;\n};\njush.textarea = (function () {\n\t//! IE sometimes inserts empty <p> in start of a string when newline is entered inside\n\t\n\tfunction findSelPos(pre) {\n\t\tvar sel = getSelection();\n\t\tif (sel.rangeCount) {\n\t\t\tvar range = sel.getRangeAt(0);\n\t\t\treturn findPosition(pre, range.startContainer, range.startOffset);\n\t\t}\n\t}\n\n\tfunction findPosition(el, container, offset) {\n\t\tvar pos = { pos: 0 };\n\t\tfindPositionRecurse(el, container, offset, pos);\n\t\treturn pos.pos;\n\t}\n\n\tfunction findPositionRecurse(child, container, offset, pos) {\n\t\tif (child.nodeType == 3) {\n\t\t\tif (child == container) {\n\t\t\t\tpos.pos += offset;\n\t\t\t\treturn true;\n\t\t\t}\n\t\t\tpos.pos += child.textContent.length;\n\t\t} else if (child == container) {\n\t\t\tfor (var i = 0; i < offset; i++) {\n\t\t\t\tfindPositionRecurse(child.childNodes[i], container, offset, pos);\n\t\t\t}\n\t\t\treturn true;\n\t\t} else {\n\t\t\tif (/^(br|div)\$/i.test(child.tagName)) {\n\t\t\t\tpos.pos++;\n\t\t\t}\n\t\t\tfor (var i = 0; i < child.childNodes.length; i++) {\n\t\t\t\tif (findPositionRecurse(child.childNodes[i], container, offset, pos)) {\n\t\t\t\t\treturn true;\n\t\t\t\t}\n\t\t\t}\n\t\t\tif (/^p\$/i.test(child.tagName)) {\n\t\t\t\tpos.pos++;\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction findOffset(el, pos) {\n\t\treturn findOffsetRecurse(el, { pos: pos });\n\t}\n\t\n\tfunction findOffsetRecurse(child, pos) {\n\t\tif (child.nodeType == 3) { // 3 - TEXT_NODE\n\t\t\tif (child.textContent.length >= pos.pos) {\n\t\t\t\treturn { container: child, offset: pos.pos };\n\t\t\t}\n\t\t\tpos.pos -= child.textContent.length;\n\t\t} else {\n\t\t\tfor (var i = 0; i < child.childNodes.length; i++) {\n\t\t\t\tif (/^br\$/i.test(child.childNodes[i].tagName)) {\n\t\t\t\t\tif (!pos.pos) {\n\t\t\t\t\t\treturn { container: child, offset: i };\n\t\t\t\t\t}\n\t\t\t\t\tpos.pos--;\n\t\t\t\t\tif (!pos.pos && i == child.childNodes.length - 1) { // last invisible <br>\n\t\t\t\t\t\treturn { container: child, offset: i };\n\t\t\t\t\t}\n\t\t\t\t} else {\n\t\t\t\t\tvar result = findOffsetRecurse(child.childNodes[i], pos);\n\t\t\t\t\tif (result) {\n\t\t\t\t\t\treturn result;\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction setSelPos(pre, pos) {\n\t\tif (pos) {\n\t\t\tvar start = findOffset(pre, pos);\n\t\t\tif (start) {\n\t\t\t\tvar range = document.createRange();\n\t\t\t\trange.setStart(start.container, start.offset);\n\t\t\t\tvar sel = getSelection();\n\t\t\t\tsel.removeAllRanges();\n\t\t\t\tsel.addRange(range);\n\t\t\t}\n\t\t}\n\t}\n\n\tfunction setText(pre, text, end) {\n\t\tvar lang = 'txt';\n\t\tif (text.length < 1e4) { // highlighting is slow with most languages\n\t\t\tvar match = /(^|\\s)(?:jush|language)-(\\S+)/.exec(pre.jushTextarea.className);\n\t\t\tlang = (match ? match[2] : 'htm');\n\t\t}\n\t\tvar html = jush.highlight(lang, text).replace(/\\n/g, '<br>');\n\t\tsetHTML(pre, html, text, end);\n\t\tif (openAc) {\n\t\t\topenAutocomplete(pre);\n\t\t\topenAc = false;\n\t\t} else {\n\t\t\tcloseAutocomplete();\n\t\t}\n\t}\n\t\n\tfunction setHTML(pre, html, text, pos) {\n\t\tpre.innerHTML = html;\n\t\tpre.lastHTML = pre.innerHTML; // not html because IE reformats the string\n\t\tpre.jushTextarea.value = text;\n\t\tsetSelPos(pre, pos);\n\t}\n\t\n\tfunction keydown(event) {\n\t\tconst ctrl = (event.ctrlKey || event.metaKey);\n\t\tif (!event.altKey) {\n\t\t\tif (!ctrl && acEl.options.length) {\n\t\t\t\tconst select =\n\t\t\t\t\t(event.key == 'ArrowDown' ? Math.min(acEl.options.length - 1, acEl.selectedIndex + 1) :\n\t\t\t\t\t(event.key == 'ArrowUp' ? Math.max(0, acEl.selectedIndex - 1) :\n\t\t\t\t\t(event.key == 'PageDown' ? Math.min(acEl.options.length - 1, acEl.selectedIndex + acEl.size) :\n\t\t\t\t\t(event.key == 'PageUp' ? Math.max(0, acEl.selectedIndex - acEl.size) :\n\t\t\t\t\tnull))))\n\t\t\t\t;\n\t\t\t\tif (select !== null) {\n\t\t\t\t\tacEl.selectedIndex = select;\n\t\t\t\t\treturn false;\n\t\t\t\t}\n\t\t\t\tif (/^(Enter|Tab)\$/.test(event.key) && !event.shiftKey) {\n\t\t\t\t\tinsertAutocomplete(this);\n\t\t\t\t\treturn false;\n\t\t\t\t}\n\t\t\t}\n\t\t\t\n\t\t\tif (ctrl) {\n\t\t\t\tif (event.key == ' ') {\n\t\t\t\t\topenAutocomplete(this);\n\t\t\t\t}\n\t\t\t} else if (autocomplete.openBy && (autocomplete.openBy.test(event.key) || event.key == 'Backspace' || (event.key == 'Enter' && event.shiftKey))) {\n\t\t\t\topenAc = true;\n\t\t\t} else if (/^(Escape|ArrowLeft|ArrowRight|Home|End)\$/.test(event.key)) {\n\t\t\t\tcloseAutocomplete();\n\t\t\t}\n\t\t}\n\t\t\n\t\tif (ctrl && !event.altKey) {\n\t\t\tvar isUndo = (event.keyCode == 90); // 90 - z\n\t\t\tvar isRedo = (event.keyCode == 89 || (event.keyCode == 90 && event.shiftKey)); // 89 - y\n\t\t\tif (isUndo || isRedo) {\n\t\t\t\tif (isRedo) {\n\t\t\t\t\tif (this.jushUndoPos + 1 < this.jushUndo.length) {\n\t\t\t\t\t\tthis.jushUndoPos++;\n\t\t\t\t\t\tvar undo = this.jushUndo[this.jushUndoPos];\n\t\t\t\t\t\tsetText(this, undo.text, undo.end)\n\t\t\t\t\t}\n\t\t\t\t} else if (this.jushUndoPos >= 0) {\n\t\t\t\t\tthis.jushUndoPos--;\n\t\t\t\t\tvar undo = this.jushUndo[this.jushUndoPos] || { html: '', text: '' };\n\t\t\t\t\tsetText(this, undo.text, this.jushUndo[this.jushUndoPos + 1].start);\n\t\t\t\t}\n\t\t\t\treturn false;\n\t\t\t}\n\t\t} else {\n\t\t\tsetLastPos(this);\n\t\t}\n\t}\n\t\n\tconst maxSize = 8;\n\tconst acEl = document.createElement('select');\n\tacEl.size = maxSize;\n\tacEl.className = 'jush-autocomplete';\n\tacEl.style.position = 'absolute';\n\tacEl.style.zIndex = 1;\n\tacEl.onclick = () => {\n\t\tinsertAutocomplete(pre);\n\t};\n\topenAc = false;\n\tcloseAutocomplete();\n\n\tfunction findState(node) {\n\t\tlet match;\n\t\twhile (node && (!/^(CODE|PRE)\$/.test(node.tagName) || !(match = node.className.match(/(^|\\s)jush-(\\w+)/)))) {\n\t\t\tnode = node.parentElement;\n\t\t}\n\t\treturn (match ? match[2] : '');\n\t}\n\n\tfunction openAutocomplete(pre) {\n\t\tconst prevSelected = acEl.options[acEl.selectedIndex];\n\t\tcloseAutocomplete();\n\t\tconst sel = getSelection();\n\t\tif (sel.rangeCount) {\n\t\t\tconst range = sel.getRangeAt(0);\n\t\t\tconst pos = findSelPos(pre);\n\t\t\tconst state = findState(range.startContainer);\n\t\t\tif (state) {\n\t\t\t\tconst ac = autocomplete(\n\t\t\t\t\tstate,\n\t\t\t\t\tpre.innerText.substring(0, pos),\n\t\t\t\t\tpre.innerText.substring(pos)\n\t\t\t\t);\n\t\t\t\tif (Object.keys(ac).length) {\n\t\t\t\t\tlet select = 0;\n\t\t\t\t\tfor (const word in ac) {\n\t\t\t\t\t\tconst option = document.createElement('option');\n\t\t\t\t\t\toption.value = ac[word];\n\t\t\t\t\t\toption.textContent = word;\n\t\t\t\t\t\tacEl.append(option);\n\t\t\t\t\t\tif (prevSelected && prevSelected.textContent == word) {\n\t\t\t\t\t\t\tselect = acEl.options.length - 1;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t\tacEl.selectedIndex = select;\n\t\t\t\t\tacEl.size = Math.min(Math.max(acEl.options.length, 2), maxSize);\n\t\t\t\t\tpositionAutocomplete();\n\t\t\t\t\tacEl.style.display = '';\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction positionAutocomplete() {\n\t\tconst sel = getSelection();\n\t\tif (sel.rangeCount && acEl.options.length) {\n\t\t\tconst pos = findSelPos(pre);\n\t\t\tconst range = sel.getRangeAt(0);\n\t\t\tconst range2 = range.cloneRange();\n\t\t\trange2.setStart(range.startContainer, Math.max(0, range.startOffset - acEl.options[0].value)); // autocompletions currently couldn't cross container boundary\n\t\t\tconst span = document.createElement('span'); // collapsed ranges have empty bounding rect\n\t\t\trange2.insertNode(span);\n\t\t\tacEl.style.left = span.offsetLeft + 'px';\n\t\t\tacEl.style.top = (span.offsetTop + 20) + 'px';\n\t\t\tspan.remove();\n\t\t\tsetSelPos(pre, pos); // required on iOS\n\t\t}\n\t}\n\t\n\tfunction closeAutocomplete() {\n\t\tacEl.options.length = 0;\n\t\tacEl.style.display = 'none';\n\t}\n\t\n\tfunction insertAutocomplete(pre) {\n\t\tconst sel = getSelection();\n\t\tconst range = sel.rangeCount && sel.getRangeAt(0);\n\t\tif (range) {\n\t\t\tconst insert = acEl.options[acEl.selectedIndex].textContent;\n\t\t\tconst offset = +acEl.options[acEl.selectedIndex].value;\n\t\t\tforceNewUndo = true;\n\t\t\tpre.lastPos = findSelPos(pre);\n\t\t\tconst start = findOffset(pre, pre.lastPos - offset);\n\t\t\tif (start) {\n\t\t\t\trange.setStart(start.container, start.offset);\n\t\t\t}\n\t\t\tdocument.execCommand('insertText', false, insert);\n\t\t\topenAutocomplete(pre);\n\t\t}\n\t}\n\t\n\tfunction setLastPos(pre) {\n\t\tif (pre.lastPos === undefined) {\n\t\t\tpre.lastPos = findSelPos(pre);\n\t\t}\n\t}\n\t\n\tvar forceNewUndo = true;\n\t\n\tfunction highlight(pre) {\n\t\tvar start = pre.lastPos;\n\t\tpre.lastPos = undefined;\n\t\tvar innerHTML = pre.innerHTML;\n\t\tif (innerHTML != pre.lastHTML) {\n\t\t\tvar end = findSelPos(pre);\n\t\t\tinnerHTML = innerHTML.replace(/<br>((<\\/[^>]+>)*<\\/?div>)(?!\$)/gi, function (all, rest) {\n\t\t\t\tif (end) {\n\t\t\t\t\tend--;\n\t\t\t\t}\n\t\t\t\treturn rest;\n\t\t\t});\n\t\t\tpre.innerHTML = innerHTML\n\t\t\t\t.replace(/<(br|div)\\b[^>]*>/gi, '\\n') // Firefox, Chrome\n\t\t\t\t.replace(/&nbsp;(<\\/[pP]\\b)/g, '\$1') // IE\n\t\t\t\t.replace(/<\\/p\\b[^>]*>(\$|<p\\b[^>]*>)/gi, '\\n') // IE\n\t\t\t\t.replace(/(&nbsp;)+\$/gm, '') // Chrome for some users\n\t\t\t;\n\t\t\tsetText(pre, pre.textContent.replace(/\\u00A0/g, ' '), end);\n\t\t\tpre.jushUndo.length = pre.jushUndoPos + 1;\n\t\t\tif (forceNewUndo || !pre.jushUndo.length || pre.jushUndo[pre.jushUndoPos].end !== start) {\n\t\t\t\tpre.jushUndo.push({ text: pre.jushTextarea.value, start: start, end: (forceNewUndo ? undefined : end) });\n\t\t\t\tpre.jushUndoPos++;\n\t\t\t\tforceNewUndo = false;\n\t\t\t} else {\n\t\t\t\tpre.jushUndo[pre.jushUndoPos].text = pre.jushTextarea.value;\n\t\t\t\tpre.jushUndo[pre.jushUndoPos].end = end;\n\t\t\t}\n\t\t}\n\t}\n\t\n\tfunction input() {\n\t\thighlight(this);\n\t}\n\t\n\tfunction paste(event) {\n\t\tif (event.clipboardData) {\n\t\t\tsetLastPos(this);\n\t\t\tif (document.execCommand('insertHTML', false, jush.htmlspecialchars(event.clipboardData.getData('text')))) { // Opera doesn't support insertText\n\t\t\t\tevent.preventDefault();\n\t\t\t}\n\t\t\tforceNewUndo = true; // highlighted in input\n\t\t}\n\t}\n\t\n\tfunction click(event) {\n\t\tif ((event.ctrlKey || event.metaKey) && event.target.href) {\n\t\t\topen(event.target.href);\n\t\t}\n\t\tcloseAutocomplete();\n\t}\n\t\n\tlet pre;\n\tlet autocomplete = () => ({});\n\taddEventListener('resize', positionAutocomplete);\n\t\n\treturn function textarea(el, autocompleter) {\n\t\tif (!window.getSelection) {\n\t\t\treturn;\n\t\t}\n\t\tif (autocompleter) {\n\t\t\tautocomplete = autocompleter;\n\t\t}\n\t\tpre = document.createElement('pre');\n\t\tpre.contentEditable = true;\n\t\tpre.className = el.className + ' jush';\n\t\tpre.style.border = '1px inset #ccc';\n\t\tpre.style.width = el.clientWidth + 'px';\n\t\tpre.style.height = el.clientHeight + 'px';\n\t\tpre.style.padding = '3px';\n\t\tpre.style.overflow = 'auto';\n\t\tpre.style.resize = 'both';\n\t\tif (el.wrap != 'off') {\n\t\t\tpre.style.whiteSpace = 'pre-wrap';\n\t\t}\n\t\tpre.jushTextarea = el;\n\t\tpre.jushUndo = [ ];\n\t\tpre.jushUndoPos = -1;\n\t\tpre.onkeydown = keydown;\n\t\tpre.oninput = input;\n\t\tpre.onpaste = paste;\n\t\tpre.onclick = click;\n\t\tpre.appendChild(document.createTextNode(el.value));\n\t\thighlight(pre);\n\t\tif (el.spellcheck === false) {\n\t\t\tpre.spellcheck = false;\n\t\t}\n\t\tel.before(pre);\n\t\tel.before(acEl);\n\t\tif (document.activeElement === el) {\n\t\t\tpre.focus();\n\t\t\tif (!el.value) {\n\t\t\t\topenAutocomplete(pre);\n\t\t\t}\n\t\t}\n\t\tacEl.style.font = getComputedStyle(pre).font;\n\t\tel.style.display = 'none';\n\t\treturn pre;\n\t};\n})();\njush.tr.txt = { php: jush.php };\njush.tr.js = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_obj: /\\s*\\{/, _1: /}/, js_code: /()/ };\njush.tr.js_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, js_doc: /\\/\\*\\*/, com: /\\/\\*/, num: jush.num, js_write: /(\\b)(write(?:ln)?)(\\()/, js_http: /(\\.)(setRequestHeader|getResponseHeader)(\\()/, js: /\\{/, _3: /(<)(\\/script)(>)/i, _2: /}/, _1: /[^.\\])}\$\\w\\s]/ };\njush.tr.js_write = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_write_code: /()/ };\njush.tr.js_http = { php: jush.php, js_reg: /\\s*\\/(?![\\/*])/, js_http_code: /()/ };\njush.tr.js_write_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_write: /\\(/, _2: /\\)/, _1: /[^\\])}\$\\w\\s]/ };\njush.tr.js_http_code = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_http: /\\(/, _2: /\\)/, _1: /[^\\])}\$\\w\\s]/ };\njush.tr.js_one = { php: jush.php, _1: /\\n/, _3: /(<)(\\/script)(>)/i };\njush.tr.js_reg = { php: jush.php, esc: /\\\\/, js_reg_bra: /\\[/, _1: /\\/[a-z]*/i }; //! highlight regexp\njush.tr.js_reg_bra = { php: jush.php, esc: /\\\\/, _1: /]/ };\njush.tr.js_doc = { _1: /\\*\\// };\njush.tr.js_arr = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_arr: /\\[/, js_obj: /\\{/, _1: /]/ };\njush.tr.js_obj = { php: jush.php, js_one: /\\s*\\/\\//, com: /\\s*\\/\\*/, js_val: /:/, _1: /\\s*}/, js_key: /()/ };\njush.tr.js_val = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, js_arr: /\\[/, js_obj: /\\{/, _1: /,|(?=})/ };\njush.tr.js_key = { php: jush.php, quo: /\"/, apo: /'/, js_bac: /`/, js_one: /\\/\\//, com: /\\/\\*/, num: jush.num, _1: /(?=[:}])/ };\njush.tr.js_bac = { php: jush.php, esc: /\\\\/, js: /\\\$\\{/, _1: /`/ };\n\njush.urls.js_write = 'https://developer.mozilla.org/en/docs/DOM/\$key.\$val';\njush.urls.js_http = 'https://www.w3.org/TR/XMLHttpRequest/#the-\$val-\$key';\njush.urls.js = ['https://developer.mozilla.org/en/\$key',\n\t'JavaScript/Reference/Global_Objects/\$1',\n\t'JavaScript/Reference/Statements/\$1',\n\t'JavaScript/Reference/Statements/do...while',\n\t'JavaScript/Reference/Statements/if...else',\n\t'JavaScript/Reference/Statements/try...catch',\n\t'JavaScript/Reference/Operators/Special/\$1',\n\t'DOM/document.\$1', 'DOM/element.\$1', 'DOM/event.\$1', 'DOM/form.\$1', 'DOM/table.\$1', 'DOM/window.\$1',\n\t'https://www.w3.org/TR/XMLHttpRequest/',\n\t'JavaScript/Reference/Global_Objects/Array.\$1',\n\t'JavaScript/Reference/Global_Objects/Array\$1',\n\t'JavaScript/Reference/Global_Objects/Date\$1',\n\t'JavaScript/Reference/Global_Objects/Function\$1',\n\t'JavaScript/Reference/Global_Objects/Number\$1',\n\t'JavaScript/Reference/Global_Objects/RegExp\$1',\n\t'JavaScript/Reference/Global_Objects/String\$1'\n];\njush.urls.js_doc = ['https://code.google.com/p/jsdoc-toolkit/wiki/Tag\$key',\n\t'\$1', 'Param', 'Augments', '\$1'\n];\n\njush.links.js_write = { 'document': /^(write|writeln)\$/ };\njush.links.js_http = { 'method': /^(setRequestHeader|getResponseHeader)\$/ };\n\njush.links2.js = /(\\b)(String\\.fromCharCode|Date\\.(?:parse|UTC)|Math\\.(?:E|LN2|LN10|LOG2E|LOG10E|PI|SQRT1_2|SQRT2|abs|acos|asin|atan|atan2|ceil|cos|exp|floor|log|max|min|pow|random|round|sin|sqrt|tan)|Array|Boolean|Date|Error|Function|JavaArray|JavaClass|JavaObject|JavaPackage|Math|Number|Object|Packages|RegExp|String|Infinity|JSON|NaN|undefined|Error|EvalError|RangeError|ReferenceError|SyntaxError|TypeError|URIError|decodeURI|decodeURIComponent|encodeURI|encodeURIComponent|eval|isFinite|isNaN|parseFloat|parseInt|(break|continue|for|function|return|switch|throw|var|while|with)|(do)|(if|else)|(try|catch|finally)|(delete|in|instanceof|new|this|typeof|void)|(alinkColor|anchors|applets|bgColor|body|characterSet|compatMode|contentType|cookie|defaultView|designMode|doctype|documentElement|domain|embeds|fgColor|forms|height|images|implementation|lastModified|linkColor|links|plugins|popupNode|referrer|styleSheets|title|tooltipNode|URL|vlinkColor|width|clear|createAttribute|createDocumentFragment|createElement|createElementNS|createEvent|createNSResolver|createRange|createTextNode|createTreeWalker|evaluate|execCommand|getElementById|getElementsByName|importNode|loadOverlay|queryCommandEnabled|queryCommandIndeterm|queryCommandState|queryCommandValue|write|writeln)|(attributes|childNodes|className|clientHeight|clientLeft|clientTop|clientWidth|dir|firstChild|id|innerHTML|lang|lastChild|localName|name|namespaceURI|nextSibling|nodeName|nodeType|nodeValue|offsetHeight|offsetLeft|offsetParent|offsetTop|offsetWidth|ownerDocument|parentNode|prefix|previousSibling|scrollHeight|scrollLeft|scrollTop|scrollWidth|style|tabIndex|tagName|textContent|addEventListener|appendChild|blur|click|cloneNode|dispatchEvent|focus|getAttribute|getAttributeNS|getAttributeNode|getAttributeNodeNS|getElementsByTagName|getElementsByTagNameNS|hasAttribute|hasAttributeNS|hasAttributes|hasChildNodes|insertBefore|item|normalize|removeAttribute|removeAttributeNS|removeAttributeNode|removeChild|removeEventListener|replaceChild|scrollIntoView|setAttribute|setAttributeNS|setAttributeNode|setAttributeNodeNS|supports|onblur|onchange|onclick|ondblclick|onfocus|onkeydown|onkeypress|onkeyup|onmousedown|onmousemove|onmouseout|onmouseover|onmouseup|onresize)|(altKey|bubbles|button|cancelBubble|cancelable|clientX|clientY|ctrlKey|currentTarget|detail|eventPhase|explicitOriginalTarget|isChar|layerX|layerY|metaKey|originalTarget|pageX|pageY|relatedTarget|screenX|screenY|shiftKey|target|timeStamp|type|view|which|initEvent|initKeyEvent|initMouseEvent|initUIEvent|stopPropagation|preventDefault)|(elements|name|acceptCharset|action|enctype|encoding|method|submit|reset)|(caption|tHead|tFoot|rows|tBodies|align|bgColor|border|cellPadding|cellSpacing|frame|rules|summary|width|createTHead|deleteTHead|createTFoot|deleteTFoot|createCaption|deleteCaption|insertRow|deleteRow)|(content|closed|controllers|crypto|defaultStatus|directories|document|frameElement|frames|history|innerHeight|innerWidth|location|locationbar|menubar|name|navigator|opener|outerHeight|outerWidth|pageXOffset|pageYOffset|parent|personalbar|pkcs11|screen|availTop|availLeft|availHeight|availWidth|colorDepth|height|left|pixelDepth|top|width|scrollbars|scrollMaxX|scrollMaxY|scrollX|scrollY|self|sidebar|status|statusbar|toolbar|window|alert|atob|back|btoa|captureEvents|clearInterval|clearTimeout|close|confirm|dump|escape|find|forward|getAttention|getComputedStyle|getSelection|home|moveBy|moveTo|open|openDialog|print|prompt|releaseEvents|resizeBy|resizeTo|scroll|scrollBy|scrollByLines|scrollByPages|scrollTo|setInterval|setTimeout|sizeToContent|stop|unescape|updateCommands|onabort|onclose|ondragdrop|onerror|onload|onpaint|onreset|onscroll|onselect|onsubmit|onunload)|(XMLHttpRequest)|(length))\\b|(\\.(?:pop|push|reverse|shift|sort|splice|unshift|concat|join|slice)|(\\.(?:getDate|getDay|getFullYear|getHours|getMilliseconds|getMinutes|getMonth|getSeconds|getTime|getTimezoneOffset|getUTCDate|getUTCDay|getUTCFullYear|getUTCHours|getUTCMilliseconds|getUTCMinutes|getUTCMonth|getUTCSeconds|setDate|setFullYear|setHours|setMilliseconds|setMinutes|setMonth|setSeconds|setTime|setUTCDate|setUTCFullYear|setUTCHours|setUTCMilliseconds|setUTCMinutes|setUTCMonth|setUTCSeconds|toDateString|toLocaleDateString|toLocaleTimeString|toTimeString|toUTCString))|(\\.(?:apply|call))|(\\.(?:toExponential|toFixed|toPrecision))|(\\.(?:exec|test))|(\\.(?:charAt|charCodeAt|concat|indexOf|lastIndexOf|localeCompare|match|replace|search|slice|split|substr|substring|toLocaleLowerCase|toLocaleUpperCase|toLowerCase|toUpperCase)))(\\s*\\(|\$)/g; // collisions: bgColor, height, width, length, name\njush.links2.js_doc = /(^[ \\t]*|\\n\\s*\\*\\s*|(?={))(@(?:augments|author|borrows|class|constant|constructor|constructs|default|deprecated|description|event|example|field|fileOverview|function|ignore|inner|lends|memberOf|name|namespace|param|private|property|public|requires|returns|see|since|static|throws|type|version)|(@argument)|(@extends)|(\\{@link))(\\b)/g;\njush.tr.sql = { one: /-- |#|--(?=\\n|\$)/, com_code: /\\/\\*![0-9]*|\\*\\//, com: /\\/\\*/, sql_sqlset: /(\\s*)(SET)(\\s+|\$)(?!NAMES\\b|CHARACTER\\b|PASSWORD\\b|(?:GLOBAL\\s+|SESSION\\s+)?TRANSACTION\\b|@[^@]|NEW\\.|OLD\\.)/i, sql_code: /()/ };\njush.tr.sql_code = { sql_apo: /'/, sql_quo: /\"/, bac: /`/, one: /-- |#|--(?=\\n|\$)/, com_code: /\\/\\*![0-9]*|\\*\\//, com: /\\/\\*/, sql_var: /\\B@/, num: jush.num, _1: /;|\\b(THEN|ELSE|LOOP|REPEAT|DO)\\b/i };\njush.tr.sql_sqlset = { one: /-- |#|--(?=\\n|\$)/, com: /\\/\\*/, sqlset_val: /=/, _1: /;|\$/ };\njush.tr.sqlset_val = { sql_apo: /'/, sql_quo: /\"/, bac: /`/, one: /-- |#|--(?=\\n|\$)/, com: /\\/\\*/, _1: /,/, _2: /;|\$/, num: jush.num }; //! comma can be inside function call\njush.tr.sqlset = { _0: /\$/ }; //! jump from SHOW VARIABLES LIKE ''\njush.tr.sqlstatus = { _0: /\$/ }; //! jump from SHOW STATUS LIKE ''\njush.tr.com_code = { _1: /()/ };\n\njush.urls.sql_sqlset = 'https://dev.mysql.com/doc/mysql/en/\$key';\njush.urls.sql = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'alter-event.html', 'alter-table.html', 'alter-view.html', 'analyze-table.html', 'create-event.html', 'create-function.html', 'create-procedure.html', 'create-index.html', 'create-table.html', 'create-trigger.html', 'create-view.html', 'drop-index.html', 'drop-table.html', 'begin-end.html', 'optimize-table.html', 'repair-table.html', 'set-transaction.html', 'show-columns.html', 'show-engines.html', 'show-index.html', 'show-processlist.html', 'show-status.html', 'show-tables.html', 'show-variables.html',\n\t'\$1.html', '\$1-statement.html', 'if-statement.html', 'repeat-statement.html', 'truncate-table.html', 'commit.html', 'savepoints.html', 'lock-tables.html', 'charset-connection.html', 'insert-on-duplicate.html', 'fulltext-search.html', 'example-auto-increment.html',\n\t'comparison-operators.html#operator_\$1', 'comparison-operators.html#function_\$1', 'any-in-some-subqueries.html', 'all-subqueries.html', 'exists-and-not-exists-subqueries.html', 'group-by-modifiers.html', 'string-functions.html#operator_\$1', 'string-comparison-functions.html#operator_\$1', 'regexp.html#operator_\$1', 'regexp.html#operator_regexp', 'logical-operators.html#operator_\$1', 'control-flow-functions.html#operator_\$1', 'arithmetic-functions.html#operator_\$1', 'cast-functions.html#operator_\$1', 'date-and-time-functions.html#function_\$1', 'date-and-time-functions.html#function_date-add',\n\t'', // keywords without link\n\t'numeric-type-syntax.html', 'date-and-time-type-syntax.html', 'string-type-syntax.html', 'mysql-spatial-datatypes.html',\n\t'mathematical-functions.html#function_\$1', 'information-functions.html#function_\$1',\n\t'\$1-storage-engine.html', 'merge-storage-engine.html',\n\t'partitioning-range.html', 'partitioning-list.html', 'partitioning-columns.html', 'partitioning-hash.html', 'partitioning-linear-hash.html', 'partitioning-key.html',\n\t'comparison-operators.html#function_\$1', 'control-flow-functions.html#function_\$1', 'string-functions.html#function_\$1', 'string-comparison-functions.html#function_\$1', 'mathematical-functions.html#function_\$1', 'date-and-time-functions.html#function_\$1', 'cast-functions.html#function_\$1', 'xml-functions.html#function_\$1', 'bit-functions.html#function_\$1', 'encryption-functions.html#function_\$1', 'information-functions.html#function_\$1', 'miscellaneous-functions.html#function_\$1', 'group-by-functions.html#function_\$1',\n\t'functions-to-convert-geometries-between-formats.html#function_asbinary',\n\t'functions-to-convert-geometries-between-formats.html#function_astext',\n\t'functions-for-testing-spatial-relations-between-geometric-objects.html#function_\$1',\n\t'functions-that-create-new-geometries-from-existing-ones.html#function_\$1',\n\t'geometry-property-functions.html#function_\$1',\n\t'gis-wkt-functions.html#function_st-\$1',\n\t'row-subqueries.html',\n\t'fulltext-search.html#function_match'\n];\njush.urls.sqlset = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'innodb-parameters.html#sysvar_\$1',\n\t'mysql-cluster-program-options-mysqld.html#option_mysqld_\$1', 'mysql-cluster-replication-conflict-resolution.html#option_mysqld_\$1', 'mysql-cluster-replication-schema.html', 'mysql-cluster-replication-starting.html', 'mysql-cluster-system-variables.html#sysvar_\$1',\n\t'replication-options-binary-log.html#option_mysqld_\$1', 'replication-options-binary-log.html#sysvar_\$1', 'replication-options-master.html#sysvar_\$1', 'replication-options-slave.html#option_mysqld_log-slave-updates', 'replication-options-slave.html#option_mysqld_\$1', 'replication-options-slave.html#sysvar_\$1', 'replication-options.html#option_mysqld_\$1',\n\t'server-options.html#option_mysqld_big-tables', 'server-options.html#option_mysqld_\$1',\n\t'server-system-variables.html#sysvar_\$1', // previously server-session-variables\n\t'server-system-variables.html#sysvar_low_priority_updates', 'server-system-variables.html#sysvar_max_join_size', 'server-system-variables.html#sysvar_\$1',\n\t'ssl-options.html#option_general_\$1'\n];\njush.urls.sqlstatus = ['https://dev.mysql.com/doc/mysql/en/\$key',\n\t'server-status-variables.html#statvar_Com_xxx',\n\t'server-status-variables.html#statvar_\$1'\n];\n\njush.links.sql_sqlset = { 'set-statement.html': /.+/ };\n\njush.links2.sql = /(\\b)(ALTER(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+EVENT|(ALTER(?:\\s+ONLINE|\\s+OFFLINE)?(?:\\s+IGNORE)?\\s+TABLE)|(ALTER(?:\\s+ALGORITHM\\s*=\\s*(?:UNDEFINED|MERGE|TEMPTABLE))?(?:\\s+DEFINER\\s*=\\s*\\S+)?(?:\\s+SQL\\s+SECURITY\\s+(?:DEFINER|INVOKER))?\\s+VIEW)|(ANALYZE(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+EVENT)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+FUNCTION)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+PROCEDURE)|(CREATE(?:\\s+ONLINE|\\s+OFFLINE)?(?:\\s+UNIQUE|\\s+FULLTEXT|\\s+SPATIAL)?\\s+INDEX)|(CREATE(?:\\s+TEMPORARY)?\\s+TABLE)|(CREATE(?:\\s+DEFINER\\s*=\\s*\\S+)?\\s+TRIGGER)|(CREATE(?:\\s+OR\\s+REPLACE)?(?:\\s+ALGORITHM\\s*=\\s*(?:UNDEFINED|MERGE|TEMPTABLE))?(?:\\s+DEFINER\\s*=\\s*\\S+)?(?:\\s+SQL\\s+SECURITY\\s+(?:DEFINER|INVOKER))?\\s+VIEW)|(DROP(?:\\s+ONLINE|\\s+OFFLINE)?\\s+INDEX)|(DROP(?:\\s+TEMPORARY)?\\s+TABLE)|(END)|(OPTIMIZE(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(REPAIR(?:\\s+NO_WRITE_TO_BINLOG|\\s+LOCAL)?\\s+TABLE)|(SET(?:\\s+GLOBAL|\\s+SESSION)?\\s+TRANSACTION\\s+ISOLATION\\s+LEVEL)|(SHOW(?:\\s+FULL)?\\s+COLUMNS)|(SHOW(?:\\s+STORAGE)?\\s+ENGINES)|(SHOW\\s+(?:INDEX|INDEXES|KEYS))|(SHOW(?:\\s+FULL)?\\s+PROCESSLIST)|(SHOW(?:\\s+GLOBAL|\\s+SESSION)?\\s+STATUS)|(SHOW(?:\\s+FULL)?\\s+TABLES)|(SHOW(?:\\s+GLOBAL|\\s+SESSION)?\\s+VARIABLES)|(ALTER\\s+(?:DATABASE|SCHEMA)|ALTER\\s+LOGFILE\\s+GROUP|ALTER\\s+SERVER|ALTER\\s+TABLESPACE|BACKUP\\s+TABLE|CACHE\\s+INDEX|CALL|CHANGE\\s+MASTER\\s+TO|CHECK\\s+TABLE|CHECKSUM\\s+TABLE|CREATE\\s+(?:DATABASE|SCHEMA)|CREATE\\s+LOGFILE\\s+GROUP|CREATE\\s+SERVER|CREATE\\s+TABLESPACE|CREATE\\s+USER|DELETE|DESCRIBE|DO|DROP\\s+(?:DATABASE|SCHEMA)|DROP\\s+EVENT|DROP\\s+FUNCTION|DROP\\s+PROCEDURE|DROP\\s+LOGFILE\\s+GROUP|DROP\\s+SERVER|DROP\\s+TABLESPACE|DROP\\s+TRIGGER|DROP\\s+USER|DROP\\s+VIEW|EXPLAIN|FLUSH|GRANT|HANDLER|HELP|INSERT|INSTALL\\s+PLUGIN|JOIN|KILL|LOAD\\s+DATA\\s+FROM\\s+MASTER|LOAD\\s+DATA|LOAD\\s+INDEX|LOAD\\s+XML|PURGE\\s+MASTER\\s+LOGS|RENAME\\s+(?:DATABASE|SCHEMA)|RENAME\\s+TABLE|RENAME\\s+USER|REPLACE|RESET\\s+MASTER|RESET\\s+SLAVE|RESIGNAL|RESTORE\\s+TABLE|REVOKE|SELECT|SET\\s+PASSWORD|SHOW\\s+AUTHORS|SHOW\\s+BINARY\\s+LOGS|SHOW\\s+BINLOG\\s+EVENTS|SHOW\\s+CHARACTER\\s+SET|SHOW\\s+COLLATION|SHOW\\s+CONTRIBUTORS|SHOW\\s+CREATE\\s+(?:DATABASE|SCHEMA)|SHOW\\s+CREATE\\s+TABLE|SHOW\\s+CREATE\\s+VIEW|SHOW\\s+(?:DATABASE|SCHEMA)S|SHOW\\s+ENGINE|SHOW\\s+ERRORS|SHOW\\s+GRANTS|SHOW\\s+MASTER\\s+STATUS|SHOW\\s+OPEN\\s+TABLES|SHOW\\s+PLUGINS|SHOW\\s+PRIVILEGES|SHOW\\s+SCHEDULER\\s+STATUS|SHOW\\s+SLAVE\\s+HOSTS|SHOW\\s+SLAVE\\s+STATUS|SHOW\\s+TABLE\\s+STATUS|SHOW\\s+TRIGGERS|SHOW\\s+WARNINGS|SHOW|SIGNAL|START\\s+SLAVE|STOP\\s+SLAVE|UNINSTALL\\s+PLUGIN|UNION|UPDATE|USE)|(LOOP|LEAVE|ITERATE|WHILE)|(IF|ELSEIF)|(REPEAT|UNTIL)|(TRUNCATE(?:\\s+TABLE)?)|(START\\s+TRANSACTION|BEGIN|COMMIT|ROLLBACK)|(SAVEPOINT|ROLLBACK\\s+TO\\s+SAVEPOINT)|((?:UN)?LOCK\\s+TABLES?)|(SET\\s+NAMES|SET\\s+CHARACTER\\s+SET)|(ON\\s+DUPLICATE\\s+KEY\\s+UPDATE)|(IN\\s+BOOLEAN\\s+MODE|IN\\s+NATURAL\\s+LANGUAGE\\s+MODE|WITH\\s+QUERY\\s+EXPANSION)|(AUTO_INCREMENT)|(IS|IS\\s+NULL)|(BETWEEN|NOT\\s+BETWEEN|IN|NOT\\s+IN)|(ANY|SOME)|(ALL)|(EXISTS|NOT\\s+EXISTS)|(WITH\\s+ROLLUP)|(SOUNDS\\s+LIKE)|(LIKE|NOT\\s+LIKE)|(NOT\\s+REGEXP|REGEXP)|(RLIKE)|(NOT|AND|OR|XOR)|(CASE)|(DIV)|(BINARY)|(CURRENT_DATE|CURRENT_TIME|CURRENT_TIMESTAMP|LOCALTIME|LOCALTIMESTAMP|UTC_DATE|UTC_TIME|UTC_TIMESTAMP)|(INTERVAL)|(ACCESSIBLE|ADD|ALTER|ANALYZE|AS|ASC|ASENSITIVE|BEFORE|BOTH|BY|CASCADE|CHANGE|CHARACTER|CHECK|CLOSE|COLLATE|COLUMN|CONDITION|CONSTRAINT|CONTINUE|CONVERT|CREATE|CROSS|CURSOR|DATABASE|DATABASES|DAY_HOUR|DAY_MICROSECOND|DAY_MINUTE|DAY_SECOND|DECLARE|DEFAULT|DELAYED|DESC|DETERMINISTIC|DISTINCT|DISTINCTROW|DROP|DUAL|EACH|ELSE|ENCLOSED|ESCAPED|EXIT|FALSE|FETCH|FLOAT4|FLOAT8|FOR|FORCE|FOREIGN|FROM|FULLTEXT|GROUP|HAVING|HIGH_PRIORITY|HOUR_MICROSECOND|HOUR_MINUTE|HOUR_SECOND|IGNORE|INDEX|INFILE|INNER|INOUT|INSENSITIVE|INT1|INT2|INT3|INT4|INT8|INTO|KEY|KEYS|LEADING|LEFT|LIMIT|LINEAR|LINES|LOAD|LOCK|LONG|LOW_PRIORITY|MASTER_SSL_VERIFY_SERVER_CERT|MATCH|MIDDLEINT|MINUTE_MICROSECOND|MINUTE_SECOND|MODIFIES|NATURAL|NO_WRITE_TO_BINLOG|NULL|OFFSET|ON|OPEN|OPTIMIZE|OPTION|OPTIONALLY|ORDER|OUT|OUTER|OUTFILE|PRECISION|PRIMARY|PROCEDURE|PURGE|RANGE|READ|READS|READ_WRITE|REFERENCES|RELEASE|RENAME|REQUIRE|RESTRICT|RETURN|RIGHT|SCHEMA|SCHEMAS|SECOND_MICROSECOND|SENSITIVE|SEPARATOR|SPATIAL|SPECIFIC|SQL|SQLEXCEPTION|SQLSTATE|SQLWARNING|SQL_BIG_RESULT|SQL_CALC_FOUND_ROWS|SQL_SMALL_RESULT|SSL|STARTING|STRAIGHT_JOIN|TABLE|TERMINATED|THEN|TO|TRAILING|TRIGGER|TRUE|UNDO|UNIQUE|UNLOCK|UNSIGNED|USAGE|USING|VALUES|VARCHARACTER|VARYING|WHEN|WHERE|WITH|WRITE|XOR|YEAR_MONTH|ZEROFILL))\\b(?!\\()|\\b(bit|tinyint|bool|boolean|smallint|mediumint|int|integer|bigint|float|double\\s+precision|double|real|decimal|dec|numeric|fixed|(date|datetime|timestamp|time|year)|(char|varchar|binary|varbinary|tinyblob|tinytext|blob|text|mediumblob|mediumtext|longblob|longtext|enum|set)|(geometry|point|linestring|polygon|multipoint|multilinestring|multipolygon|geometrycollection)|(mod)|(CURRENT_USER)|(InnoDB|MyISAM|MEMORY|CSV|ARCHIVE|BLACKHOLE|MERGE|FEDERATED)|(MRG_MyISAM)|(PARTITION\\s+BY\\s+RANGE)|(PARTITION\\s+BY\\s+LIST)|(PARTITION\\s+BY\\s+COLUMNS)|(PARTITION\\s+BY\\s+HASH)|(PARTITION\\s+BY\\s+LINEAR\\s+HASH)|(PARTITION\\s+BY(?:\\s+LINEAR)?\\s+KEY))\\b|\\b(coalesce|greatest|isnull|interval|least|(if|ifnull|nullif)|(ascii|bin|bit_length|char|char_length|character_length|concat|concat_ws|conv|elt|export_set|field|find_in_set|format|hex|insert|instr|lcase|left|length|load_file|locate|lower|lpad|ltrim|make_set|mid|oct|octet_length|ord|position|quote|repeat|replace|reverse|right|rpad|rtrim|soundex|sounds_like|space|substr|substring|substring_index|trim|ucase|unhex|upper)|(strcmp)|(abs|acos|asin|atan|atan2|ceil|ceiling|cos|cot|crc32|degrees|exp|floor|ln|log|log2|log10|pi|pow|power|radians|rand|round|sign|sin|sqrt|tan|truncate)|(adddate|addtime|convert_tz|curdate|curtime|date|datediff|date_add|date_format|date_sub|day|dayname|dayofmonth|dayofweek|dayofyear|extract|from_days|from_unixtime|get_format|hour|last_day|makedate|maketime|microsecond|minute|month|monthname|now|period_add|period_diff|quarter|second|sec_to_time|str_to_date|subdate|subtime|sysdate|time|timediff|timestamp|timestampadd|timestampdiff|time_format|time_to_sec|to_days|to_seconds|unix_timestamp|week|weekday|weekofyear|year|yearweek)|(cast|convert)|(extractvalue|updatexml)|(bit_count)|(aes_encrypt|aes_decrypt|compress|decode|encode|des_decrypt|des_encrypt|encrypt|md5|old_password|password|sha|sha1|uncompress|uncompressed_length)|(benchmark|charset|coercibility|collation|connection_id|database|found_rows|last_insert_id|row_count|schema|session_user|system_user|user|version)|(default|get_lock|inet_aton|inet_ntoa|is_free_lock|is_used_lock|master_pos_wait|name_const|release_lock|sleep|uuid|uuid_short|values)|(avg|bit_and|bit_or|bit_xor|count|count_distinct|group_concat|min|max|std|stddev|stddev_pop|stddev_samp|sum|var_pop|var_samp|variance)|(asbinary|aswkb)|(astext|aswkt)|(mbrcontains|mbrdisjoint|mbrequal|mbrintersects|mbroverlaps|mbrtouches|mbrwithin|contains|crosses|disjoint|equals|intersects|overlaps|touches|within)|(buffer|convexhull|difference|intersection|symdifference)|(dimension|envelope|geometrytype|srid|boundary|isempty|issimple|x|y|endpoint|glength|numpoints|pointn|startpoint|isring|isclosed|area|exteriorring|interiorringn|numinteriorrings|centroid|geometryn|numgeometries)|(geomcollfromtext|geomfromtext|linefromtext|mlinefromtext|mpointfromtext|mpolyfromtext|pointfromtext|polyfromtext|bdmpolyfromtext|bdpolyfromtext|geomcollfromwkb|geomfromwkb|linefromwkb|mlinefromwkb|mpointfromwkb|mpolyfromwkb|pointfromwkb|polyfromwkb|bdmpolyfromwkb|bdpolyfromwkb|geometrycollection|linestring|multilinestring|multipoint|multipolygon|point|polygon)|(row)|(match|against))(\\s*\\(|\$)/gi; // collisions: char, set, union(), allow parenthesis - IN, ANY, ALL, SOME, NOT, AND, OR, XOR\njush.links2.sqlset = /(\\b)(ignore_builtin_innodb|innodb_adaptive_hash_index|innodb_additional_mem_pool_size|innodb_autoextend_increment|innodb_autoinc_lock_mode|innodb_buffer_pool_awe_mem_mb|innodb_buffer_pool_size|innodb_commit_concurrency|innodb_concurrency_tickets|innodb_data_file_path|innodb_data_home_dir|innodb_doublewrite|innodb_fast_shutdown|innodb_file_io_threads|innodb_file_per_table|innodb_flush_log_at_trx_commit|innodb_flush_method|innodb_force_recovery|innodb_checksums|innodb_lock_wait_timeout|innodb_locks_unsafe_for_binlog|innodb_log_arch_dir|innodb_log_archive|innodb_log_buffer_size|innodb_log_file_size|innodb_log_files_in_group|innodb_log_group_home_dir|innodb_max_dirty_pages_pct|innodb_max_purge_lag|innodb_mirrored_log_groups|innodb_open_files|innodb_rollback_on_timeout|innodb_stats_on_metadata|innodb_support_xa|innodb_sync_spin_loops|innodb_table_locks|innodb_thread_concurrency|innodb_thread_sleep_delay|innodb_use_legacy_cardinality_algorithm|(ndb[-_]batch[-_]size)|(ndb[-_]log[-_]update[-_]as[-_]write|ndb_log_updated_only)|(ndb_log_orig)|(slave[-_]allow[-_]batching)|(have_ndbcluster|multi_range_count|ndb_autoincrement_prefetch_sz|ndb_cache_check_time|ndb_extra_logging|ndb_force_send|ndb_use_copying_alter_table|ndb_use_exact_count|ndb_wait_connected)|(log[-_]bin[-_]trust[-_]function[-_]creators|log[-_]bin)|(binlog_cache_size|max_binlog_cache_size|max_binlog_size|sync_binlog)|(auto_increment_increment|auto_increment_offset)|(ndb_log_empty_epochs)|(log[-_]slave[-_]updates|report[-_]host|report[-_]password|report[-_]port|report[-_]user|slave[-_]net[-_]timeout|slave[-_]skip[-_]errors)|(init_slave|rpl_recovery_rank|slave_compressed_protocol|slave_exec_mode|slave_transaction_retries|sql_slave_skip_counter)|(master[-_]bind|slave[-_]load[-_]tmpdir|server[-_]id)|(sql_big_tables)|(basedir|big[-_]tables|binlog[-_]format|collation[-_]server|datadir|debug|delay[-_]key[-_]write|engine[-_]condition[-_]pushdown|event[-_]scheduler|general[-_]log|character[-_]set[-_]filesystem|character[-_]set[-_]server|character[-_]sets[-_]dir|init[-_]file|language|large[-_]pages|log[-_]error|log[-_]output|log[-_]queries[-_]not[-_]using[-_]indexes|log[-_]slow[-_]queries|log[-_]warnings|log|low[-_]priority[-_]updates|memlock|min[-_]examined[-_]row[-_]limit|old[-_]passwords|open[-_]files[-_]limit|pid[-_]file|port|safe[-_]show[-_]database|secure[-_]auth|secure[-_]file[-_]priv|skip[-_]external[-_]locking|skip[-_]networking|skip[-_]show[-_]database|slow[-_]query[-_]log|socket|sql[-_]mode|tmpdir|version)|(autocommit|error_count|foreign_key_checks|identity|insert_id|last_insert_id|profiling|profiling_history_size|rand_seed1|rand_seed2|sql_auto_is_null|sql_big_selects|sql_buffer_result|sql_log_bin|sql_log_off|sql_log_update|sql_notes|sql_quote_show_create|sql_safe_updates|sql_warnings|timestamp|unique_checks|warning_count)|(sql_low_priority_updates)|(sql_max_join_size)|(automatic_sp_privileges|back_log|bulk_insert_buffer_size|collation_connection|collation_database|completion_type|concurrent_insert|connect_timeout|date_format|datetime_format|default_week_format|delayed_insert_limit|delayed_insert_timeout|delayed_queue_size|div_precision_increment|expire_logs_days|flush|flush_time|ft_boolean_syntax|ft_max_word_len|ft_min_word_len|ft_query_expansion_limit|ft_stopword_file|general_log_file|group_concat_max_len|have_archive|have_blackhole_engine|have_compress|have_crypt|have_csv|have_dynamic_loading|have_example_engine|have_federated_engine|have_geometry|have_innodb|have_isam|have_merge_engine|have_openssl|have_partitioning|have_query_cache|have_raid|have_row_based_replication|have_rtree_keys|have_ssl|have_symlink|hostname|character_set_client|character_set_connection|character_set_database|character_set_results|character_set_system|init_connect|interactive_timeout|join_buffer_size|keep_files_on_create|key_buffer_size|key_cache_age_threshold|key_cache_block_size|key_cache_division_limit|large_page_size|lc_time_names|license|local_infile|locked_in_memory|log_bin|long_query_time|lower_case_file_system|lower_case_table_names|max_allowed_packet|max_connect_errors|max_connections|max_delayed_threads|max_error_count|max_heap_table_size|max_insert_delayed_threads|max_join_size|max_length_for_sort_data|max_prepared_stmt_count|max_relay_log_size|max_seeks_for_key|max_sort_length|max_sp_recursion_depth|max_tmp_tables|max_user_connections|max_write_lock_count|myisam_data_pointer_size|myisam_max_sort_file_size|myisam_recover_options|myisam_repair_threads|myisam_sort_buffer_size|myisam_stats_method|myisam_use_mmap|named_pipe|net_buffer_length|net_read_timeout|net_retry_count|net_write_timeout|new|old|optimizer_prune_level|optimizer_search_depth|optimizer_switch|plugin_dir|preload_buffer_size|prepared_stmt_count|protocol_version|pseudo_thread_id|query_alloc_block_size|query_cache_limit|query_cache_min_res_unit|query_cache_size|query_cache_type|query_cache_wlock_invalidate|query_prealloc_size|range_alloc_block_size|read_buffer_size|read_only|read_rnd_buffer_size|relay_log_purge|relay_log_space_limit|shared_memory|shared_memory_base_name|slow_launch_time|slow_query_log_file|sort_buffer_size|sql_select_limit|storage_engine|sync_frm|system_time_zone|table_cache|table_definition_cache|table_lock_wait_timeout|table_open_cache|table_type|thread_cache_size|thread_concurrency|thread_handling|thread_stack|time_format|time_zone|timed_mutexes|tmp_table_size|transaction_alloc_block_size|transaction_prealloc_size|tx_isolation|updatable_views_with_limit|version_comment|version_compile_machine|version_compile_os|wait_timeout)|(ssl[-_]ca|ssl[-_]capath|ssl[-_]cert|ssl[-_]cipher|ssl[-_]key))((?!-)\\b)/gi;\njush.links2.sqlstatus = /()(Com_.+|(.+))()/gi;\n";
```

### ⚫ XSS — `adminer.php:16865` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -16865 +16865 @@
+		// FIX: esc_html( $limit )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input type='number' name='limit' class='size' value='" . intval($limit) . "'>";
```

### ⚫ XSS — `adminer.php:18899` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -18899 +18899 @@
+						// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 						echo "<a href='" . h(ME . "$key=") . urlencode(is_array($val) ? $val[0] : $val) . "'>$desc</a> » ";
```

### ⚫ XSS — `adminer.php:20096` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20096 +20096 @@
+		// FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<li><a href='" . h($link . "table=" . urlencode($row["table"])) . "'>" . ($row["ns"] != $_GET["ns"] ? "<b>" . h($row["ns"]) . "</b>." : "") . h($row["table"]) . "</a>";
```

### ⚫ XSS — `adminer.php:20113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20113 +20113 @@
+	// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<p class="links"><a href="' . h(ME) . 'indexes=' . urlencode($TABLE) . '">' . lang(136) . "</a>\n";
```

### ⚫ XSS — `adminer.php:20144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20144 +20144 @@
+		// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p class="links"><a href="' . h(ME) . 'foreign=' . urlencode($TABLE) . '">' . lang(140) . "</a>\n";
```

### ⚫ XSS — `adminer.php:20155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20155 +20155 @@
+				// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<td><a href='" . h(ME . 'check=' . urlencode($TABLE) . '&name=' . urlencode($key)) . "'>" . lang(139) . "</a>";
```

### ⚫ XSS — `adminer.php:20160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20160 +20160 @@
+		// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p class="links"><a href="' . h(ME) . 'check=' . urlencode($TABLE) . '">' . lang(142) . "</a>\n";
```

### ⚫ XSS — `adminer.php:20174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20174 +20174 @@
+	// FIX: esc_html( $TABLE )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<p class="links"><a href="' . h(ME) . 'trigger=' . urlencode($TABLE) . '">' . lang(144) . "</a>\n";
```

### ⚫ XSS — `adminer.php:20253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20253 +20253 @@
+	// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<a href="' . h(ME) . 'table=' . urlencode($name) . '"><b>' . h($name) . "</b></a>";
```

### ⚫ XSS — `adminer.php:20306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20306 +20306 @@
+// FIX: esc_html( $SCHEMA )   /* or esc_attr / wp_kses_post depending on context */
 <p class="links"><a href="<?php echo h(ME . "schema=" . urlencode($SCHEMA)); ?>" id="schema-link"><?php echo lang(146); ?></a>
```

### ⚫ XSS — `adminer.php:20569` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -20569 +20569 @@
+	// FIX: esc_html( $row["User"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<tr><td>' . h($row["User"]) . "<td>" . h($row["Host"]) . '<td><a href="' . h(ME . 'user=' . urlencode($row["User"]) . '&host=' . urlencode($row["Host"])) . '">' . lang(12) . "</a>\n";
```

### ⚫ XSS — `adminer.php:23039` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23039 +23039 @@
+				// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<th>' . (support("table") || support("indexes") ? "<a href='" . h(ME) . "table=" . urlencode($name) . "' title='" . lang(34) . "' id='$id'>" . h($name) . '</a>' : h($name));
```

### ⚫ XSS — `adminer.php:23042` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23042 +23042 @@
+					// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<td colspan="6">' . (support("view") ? "<a href='" . h(ME) . "view=" . urlencode($name) . "' title='" . lang(35) . "'>$title</a>" : $title);
```

### ⚫ XSS — `adminer.php:23043` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23043 +23043 @@
+					// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<td align="right"><a href="' . h(ME) . "select=" . urlencode($name) . '" title="' . lang(33) . '">?</a>';
```

### ⚫ XSS — `adminer.php:23115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23115 +23115 @@
+					// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 					$name = ($row["SPECIFIC_NAME"] == $row["ROUTINE_NAME"] ? "" : "&name=" . urlencode($row["ROUTINE_NAME"])); // not computed on the pages to be able to print the header first
```

### ⚫ XSS — `adminer.php:23117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23117 +23117 @@
+					// FIX: esc_html( $row["ROUTINE_TYPE"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<th><a href="' . h(ME . ($row["ROUTINE_TYPE"] != "PROCEDURE" ? 'callf=' : 'call=') . urlencode($row["SPECIFIC_NAME"]) . $name) . '">' . h($row["ROUTINE_NAME"]) . '</a>';
```

### ⚫ XSS — `adminer.php:23120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23120 +23120 @@
+					// FIX: esc_html( $row["ROUTINE_TYPE"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<td><a href="' . h(ME . ($row["ROUTINE_TYPE"] != "PROCEDURE" ? 'function=' : 'procedure=') . urlencode($row["SPECIFIC_NAME"]) . $name) . '">' . lang(139) . "</a>";
```

### ⚫ XSS — `adminer.php:23145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminer.php
+++ b/adminer.php
@@ -23145 +23145 @@
+					// FIX: esc_html( $row["Name"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<td><a href="' . h(ME) . 'event=' . urlencode($row["Name"]) . '">' . lang(139) . '</a>';
```

---

```
======================================
Round Summary

Target:          db-access-adminer
Version:         3.1.0
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      207  FalsePositives(x-verified): 22
Root Cause:      header("Content-Disposition: attachment; filename=" . adminer()->dumpFilename($i
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
