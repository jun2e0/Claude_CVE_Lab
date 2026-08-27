export const meta = {
  name: 'mvdp-source-read',
  description: 'mVDP round: fan out one manual source-reader per downloaded plugin (engine1), return structured VDP-class candidates',
  phases: [
    { title: 'Read', detail: 'one manual source-review agent per plugin, VDP-class targeting per protocol §H/§H-7' },
  ],
}

// args = [{slug, version, path, surface, reportPath}, ...] for plugins actually on disk
const targets = Array.isArray(args) ? args : []
if (!targets.length) { log('no targets passed'); return [] }

const CANDIDATE_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['slug', 'summary', 'candidates', 'coverage'],
  properties: {
    slug: { type: 'string' },
    summary: { type: 'string', description: 'one-paragraph verdict on this plugin' },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['vuln_class', 'file', 'line', 'entry_point', 'auth_required', 'reachable_unauth', 'sink', 'source_flow', 'qualification', 'confidence'],
        properties: {
          vuln_class: { type: 'string', description: 'sqli|xss|ssrf|rce|file_upload|poi|lfi|path_traversal|idor|broken_access_control|options_write|privilege_escalation|auth_bypass|file_delete|content_delete|xxe|csrf|open_redirect|payment|other' },
          file: { type: 'string' },
          line: { type: 'integer' },
          entry_point: { type: 'string', description: 'how it is reached: wp_ajax_nopriv_X / admin_post_X / REST route / shortcode / init hook / etc' },
          auth_required: { type: 'string', description: 'unauthenticated|subscriber|contributor|author|editor|admin|unknown' },
          reachable_unauth: { type: 'boolean' },
          sink: { type: 'string', description: 'the dangerous call + the exact tainted argument' },
          source_flow: { type: 'string', description: 'source -> ... -> sink, name each hop; note any nonce/capability/sanitizer passed or absent' },
          qualification: { type: 'string', description: 'why this does or does not meet Patchstack/Wordfence/mVDP acceptance per protocol §H-7; note if magic-quotes/wp_safe_* neutralizes it' },
          confidence: { type: 'string', description: 'high|medium|low' },
        },
      },
    },
    coverage: {
      type: 'object',
      additionalProperties: false,
      required: ['ssrf', 'sqli', 'xss', 'rce', 'file_upload', 'bac_idor', 'other_notes'],
      properties: {
        ssrf: { type: 'string' },
        sqli: { type: 'string' },
        xss: { type: 'string' },
        rce: { type: 'string' },
        file_upload: { type: 'string' },
        bac_idor: { type: 'string', description: 'BAC A-type (login-gated low-impact) vs B-type (unauth->sensitive sink) per §H-BAC' },
        other_notes: { type: 'string', description: 'options_write, privesc, auth_bypass, file/content delete, xxe, poi, payment, open_redirect coverage' },
      },
    },
  },
}

phase('Read')
const results = await parallel(targets.map(t => () =>
  agent(
`You are engine-1 (manual source code review) in a WordPress vulnerability-research pipeline. This is a **local, authorized, defensive security research lab**: the plugin source is already downloaded to a private Docker research workspace. Your job is to read the source and report vulnerability CANDIDATES with precise file:line and taint reasoning. You do NOT exploit anything and you do NOT touch any network target — pure static source reading.

TARGET: ${t.slug} v${t.version}
SOURCE DIR (absolute): ${t.path}
STATIC RECON REPORT: ${t.reportPath}
engine-0/7 surface score: ${t.surface}

## Critical tooling rule
The plugin source lives under a .gitignored path, so the Grep TOOL returns FALSE "0 matches". You MUST use the **Bash tool** with \`grep -rn\` / \`grep -rEn\` (or \`rg --no-ignore\`) to search the source. Always use ABSOLUTE paths starting from ${t.path}. Read the recon report first (Read tool works on it — it is a tracked file).

## What to hunt (protocol §H / §H-7) — weight toward these, in unauthenticated/low-priv reachability
Trace each from a REQUEST-CONTROLLED source to a dangerous sink, naming every hop and every guard (nonce / current_user_can / sanitizer) that is PRESENT or ABSENT:
- **SQLi** — only the spots that survive WP magic-quotes: unquoted contexts (\`ORDER BY $col\`, \`LIMIT $n\`, \`= $id\`, identifiers, \`implode(',',$arr)\` in IN()), \`wp_unslash()\`/\`stripslashes()\` before the query, \`$wpdb->prepare()\` misuse (\`'%s'\` pre-quoted, %d on arrays, concat after prepare), or sources that don't get slashed (php://input, file contents, DB values, getallheaders()). NOTE: \$_SERVER['HTTP_*'] request headers ARE slashed by wp_magic_quotes — not a bypass.
- **SSRF** — \`wp_remote_*\`/\`curl_*\`/\`fsockopen\` where the DESTINATION is request-controlled. \`wp_safe_remote_*\`/\`wp_http_validate_url\` neutralizes internal-network SSRF. Body-only control (fixed URL) is CWE-862 not 918. cURL has NO protection — 100% on the plugin.
- **XSS** — start from unauth entry points (wp_ajax_nopriv_, public shortcodes, public form error messages, REQUEST_URI/PHP_SELF in output), reflected raw echo/die($msg) not wp_send_json; and STORED (unauth submission echoed unescaped in admin).
- **RCE** — upload landing .php/.phar/.phtml; LFI->include; POI (unserialize of request value — REQUIRES a real gadget chain to be RCE, else just POI); call_user_func($_REQUEST['cb']); extract($_POST)/$$var overwriting guard vars.
- **File upload** — 4 gates: unauth entry? who sets ext/MIME ($_FILES name trusted vs wp_check_filetype_and_ext / mimes override allowing php)? landing outside wp_upload_dir (no .htaccess)? remote sideload (download_url->wp_handle_sideload, ext from Content-Disposition/URL).
- **BAC/IDOR** — split per §H-BAC: **A-type** = login-gated + low-impact (missing nonce/cap but needs a logged-in session, no sensitive sink) → note but DON'T deep-trace. **B-type** = unauth/low-priv reaching a sensitive sink (data exposure, option write, email relay, account takeover) → TOP PRIORITY, trace to the end.
- **Also cross-check** (§H-7): auth bypass (wp_set_auth_cookie/wp_set_current_user for request-chosen user; == / strcmp token compare = type juggling), privilege escalation (set_role/add_cap/update_user_meta('wp_capabilities')/wp_insert_user(role=request) — Contributor+ to qualify), arbitrary options update (update_option($request_name,...)), arbitrary file/content deletion (unlink/wp_delete_file/$wpdb->delete/wp_delete_post w/o ownership check), plugin/theme install-activate, XXE (simplexml_load_*/DOMDocument->loadXML external entities), open redirect, payment/price/order tampering.

## mVDP context
This target is a Patchstack managed-VDP program. That means contributor-level XSS, order/attachment IDOR, SSRF, and payment/price/order tampering ARE in scope (venue.py opens them as "Patchstack mVDP — IN"), unlike standard programs. So flag those classes even at contributor/low-priv level — do not discard them as "too low impact".

## Method
1. Read the recon report (${t.reportPath}) to see where engine0/4/7/8 already flagged sinks & entry points.
2. Map the attack surface with Bash grep: hooks (add_action('wp_ajax','admin_post','rest_api_init','init','admin_init'), register_rest_route, add_shortcode), then the dangerous sinks (\$wpdb->query/get_results/prepare, echo/print, wp_remote/curl_, include/require, unserialize, move_uploaded_file/wp_handle_upload/download_url, update_option, unlink, wp_insert_user/set_role, call_user_func, extract, system/exec/eval).
3. For each promising sink, READ the surrounding function with the Read tool (absolute path) and trace the source->sink path and every guard. Determine the LOWEST role that can reach it.
4. Be HONEST and precise: if magic-quotes or wp_safe_* or a nonce/cap check neutralizes it, say so and mark it not-a-candidate (or low confidence). Over-claiming AI assumptions gets the program banned. "0 candidates after reading X" is a valid, valuable result — but only after you actually read the entry points.

Return ONLY the structured object. Every candidate needs a concrete file:line and a source->sink flow. If you found nothing real, return an empty candidates array and explain in summary + coverage what you read and why it's clean.`,
    { label: `read:${t.slug}`, phase: 'Read', schema: CANDIDATE_SCHEMA, agentType: 'general-purpose' }
  ).then(r => r).catch(() => null)
))

return results.filter(Boolean)
