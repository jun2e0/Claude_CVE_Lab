export const meta = {
  name: 'vdp-deep-read-fanout',
  description: 'VDP-mode engine1 fan-out: one subagent per plugin does full source deep-read hunting high-impact VDP classes',
  phases: [
    { title: 'VDP deep-read' },
  ],
}

// args = { round: "R1", targets: [ {slug, version, note}, ... ] }
const round = args && args.round ? args.round : 'R?'
const targets = (args && args.targets) ? args.targets : []

const PLUGINS_DIR = 'platforms/wordpress/plugins'

const SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['slug', 'examined', 'candidates', 'class_coverage', 'verdict'],
  properties: {
    slug: { type: 'string' },
    version: { type: 'string' },
    examined: {
      type: 'string',
      description: 'What you read: files/LOC covered, entry points enumerated, how you searched (grep -rn). Be concrete.',
    },
    entry_points: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['kind', 'location', 'trust_boundary'],
        properties: {
          kind: { type: 'string', description: 'ajax_nopriv|ajax|rest|admin_post_nopriv|admin_post|shortcode|init_hook|admin_page|other' },
          location: { type: 'string', description: 'file:line' },
          trust_boundary: { type: 'string', description: 'unauth|low-priv(subscriber/contributor)|admin|gated-by-X' },
        },
      },
    },
    candidates: {
      type: 'array',
      description: 'Real vulnerability candidates that survived FP pre-clearance. Empty array if none.',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['klass', 'file', 'line', 'entry_point', 'unauth_reachable', 'flow', 'guard_analysis', 'fp_cleared', 'vdp_qualifies', 'confidence', 'why'],
        properties: {
          klass: { type: 'string', description: 'sqli|xss_reflected|xss_stored|ssrf|rce|lfi|upload|poi|privesc|options_write|auth_bypass|file_delete|file_read|content_delete|bac_typeB|csrf|open_redirect|other' },
          file: { type: 'string' },
          line: { type: 'integer' },
          entry_point: { type: 'string', description: 'the reachable entry point + how the attacker reaches this' },
          unauth_reachable: { type: 'boolean' },
          flow: { type: 'string', description: 'input source -> transforms/sanitizers -> sink, across function boundaries' },
          guard_analysis: { type: 'string', description: 'what auth/nonce/ownership guards exist or are missing; WHERE any nonce is minted' },
          fp_cleared: { type: 'string', description: 'which recurring-FP checks you applied and how it passed (magic-quotes, safe_remote, nonce-source, etc.)' },
          vdp_qualifies: { type: 'boolean', description: 'meets Patchstack/WPScan acceptance per the hunting targets' },
          confidence: { type: 'string', description: 'high|medium|low' },
          why: { type: 'string', description: 'concise reasoning + what a dynamic PoC would need to confirm' },
        },
      },
    },
    class_coverage: {
      type: 'object',
      additionalProperties: false,
      required: ['sqli', 'xss', 'ssrf', 'rce', 'upload', 'bac'],
      properties: {
        sqli: { type: 'string' },
        xss: { type: 'string' },
        ssrf: { type: 'string' },
        rce: { type: 'string' },
        upload: { type: 'string' },
        bac: { type: 'string', description: 'type A (login-gated low-impact, deprioritized) vs type B (unauth/low-priv reaching sensitive sink)' },
      },
    },
    verdict: { type: 'string', description: 'clean | candidates:N — one-line bottom line' },
  },
}

function promptFor(t) {
  const dir = PLUGINS_DIR + '/' + t.slug
  return [
    'You are a WordPress plugin security auditor performing a VDP-mode DEEP SOURCE REVIEW of exactly ONE plugin.',
    'This is the PRIMARY diagnosis (engine1) — automated scanners are only recon; you are the verdict.',
    '',
    'PLUGIN: ' + t.slug + (t.version ? (' v' + t.version) : ''),
    'SOURCE PATH: ' + dir,
    (t.note ? ('AUTOMATED-SCAN NOTE: ' + t.note) : ''),
    '',
    '⛔ CRITICAL TOOLING RULE: platforms/wordpress/plugins/ is gitignored, so the Grep TOOL returns FALSE "0 matches".',
    '   You MUST search source with the Bash tool using `grep -rn` (or `rg --no-ignore`). Use Read to open files.',
    '   Positive control: `grep -rln "function" <dir>` must return files — if it returns nothing your path/quoting is wrong, fix it before trusting any 0.',
    '',
    'STEP 1 — Enumerate EVERY entry point (trust boundary first):',
    '  grep -rn "wp_ajax_nopriv_\\|wp_ajax_\\|register_rest_route\\|admin_post_nopriv_\\|admin_post_\\|add_shortcode\\|template_redirect\\|admin_init\\|->add(\\|add_action( *.init" <dir>',
    '  Also find raw request reads: grep -rn "\\$_GET\\|\\$_POST\\|\\$_REQUEST\\|\\$_FILES\\|\\$_SERVER\\|php://input" <dir>',
    '  For REST routes, read the permission_callback (__return_true / missing = unauth).',
    '  For admin pages, read the capability arg of add_menu_page/add_submenu_page.',
    '',
    'STEP 2 — For each entry point, trace input -> sink ACROSS function boundaries. Read the ENTIRE enclosing function from its definition (auth gates live at the top), not just the sink line. Check sanitizers on the path (sanitize_*, esc_*, $wpdb->prepare, absint/intval, whitelists).',
    '',
    'STEP 3 — Hunt these HIGH-IMPACT classes, judging by UNAUTH / low-priv reachability:',
    '  SQLi, XSS (stored + reflected), SSRF, RCE (upload->php landing / LFI include / POI+gadget / call_user_func($req) / extract($_POST)),',
    '  File upload, PHP Object Injection, Privilege escalation, Arbitrary options update (update_option with controlled name),',
    '  Authentication bypass (wp_set_auth_cookie/wp_set_current_user for a request-chosen user; token compared with ==/!=/strcmp),',
    '  Arbitrary file delete/read/download, Arbitrary content deletion (wp_delete_post/user/comment/term, $wpdb->delete w/o ownership),',
    '  Plugin/Theme install/activate, XXE, Directory traversal, BAC type B (unauth/low-priv reaching a SENSITIVE sink:',
    '    credential-option READ echoed to response, options write, email relay, account takeover).',
    '',
    'STEP 4 — PRE-CLEAR recurring false positives (do NOT report these as candidates):',
    '  • SQLi magic-quotes: WordPress auto-slashes $_GET/$_POST/$_REQUEST/$_COOKIE AND all of $_SERVER (incl HTTP_* headers).',
    '    A quoted-context string built from those (... LIKE \'$x\' / = \'$x\') is DEFENDED unless code calls wp_unslash()/stripslashes() to restore the quote.',
    '    Real SQLi is: unquoted context (ORDER BY $col, LIMIT $n, = $id, table/column identifiers, IN (implode(",",$arr))), OR wp_unslash-restored, OR truly-unslashed sources (php://input body, file contents, DB values, getallheaders()). If unsure, say so and mark confidence low.',
    '  • SSRF: wp_safe_remote_* / wp_http_validate_url = NOT SSRF (validates against private IPs). Only wp_remote_* or raw curl_* with an attacker-controlled DESTINATION URL qualify. Body-only control = CWE-862, not SSRF. Literal/constant/home_url() destination = not SSRF.',
    '  • BAC / nonce: a nonce is NOT authorization if it is minted on the front-end / printed into HTML / a data-* attribute / wp_localize_script broadcast to visitors. grep the nonce ACTION string to find wp_create_nonce/data-nonce and see WHO can read it. A nopriv handler guarded only by a front-end nonce = effectively unauth.',
    '  • class_exists($userinput) is NOT an LFI primitive — path separators (/ . -) make PHP skip the autoloader.',
    '  • Ignore engine artifacts: array key named "include", string literal "print", call_user_func($cb,$tainted) where only the ARG is tainted, local variables named like sinks ($include/$echo).',
    '  • admin_enqueue_scripts + $_GET[\'page\'] minting a nonce is gated by wp-admin/admin.php capability check — not a nonce leak unless the submenu capability itself is low (read).',
    '  • isset($_POST[\'..nonce\']) is NOT a nonce check — confirm the value is actually passed to wp_verify_nonce/check_ajax_referer.',
    '  • Custom guard wrappers may fail-open (return true on empty input) — read the wrapper body for return-true paths.',
    '',
    'STEP 5 — Report via the structured schema. Rules:',
    '  • Only list candidates that survived STEP 4. Empty candidates array is a valid, honest result.',
    '  • "0 candidates" must mean "examined and found none", NOT "did not look". Fill class_coverage for all of sqli/xss/ssrf/rce/upload/bac saying what you examined.',
    '  • For BAC, classify type A (login-gated, low-impact — deprioritize) vs type B (unauth/low-priv reaching sensitive sink — the priority).',
    '  • Do NOT run any dynamic exploit, Docker, or HTTP requests. Static source review only. The orchestrator dynamically verifies promising candidates afterward.',
    '  • Be precise with file:line so the orchestrator can jump straight to it.',
  ].filter(Boolean).join('\n')
}

phase('VDP deep-read')
log(round + ': fanning out ' + targets.length + ' plugins for VDP deep-read')

const results = await parallel(
  targets.map((t) => () =>
    agent(promptFor(t), {
      label: 'vdp:' + t.slug,
      phase: 'VDP deep-read',
      schema: SCHEMA,
      agentType: 'general-purpose',
    })
  )
)

const clean = results.filter(Boolean)
const withCands = clean.filter((r) => r.candidates && r.candidates.length > 0)
log(round + ': ' + clean.length + '/' + targets.length + ' agents returned; ' + withCands.length + ' have candidates')

return { round, count: clean.length, results: clean }
