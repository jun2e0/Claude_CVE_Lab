<?php
/**
 * Plugin Name: RT <slug> 확인 헬퍼 (로컬 전용)
 * Description: <plugin> <version> — <취약점 한 줄> 확인용 버튼 페이지.
 *              mu-plugin 으로 넣고 확인이 끝나면 반드시 삭제한다.
 *
 * 열기: http://localhost:8080/?rt_<slug>_verify=1  (관리자 로그인 상태)
 *
 * ⚠ 로컬 Docker 랩 전용. 남의 사이트 대상 실행 금지.
 *
 * ── POC_FORMAT.md §3-2 골격. 지켜야 하는 것 ─────────────────────────────
 *  1) 관리자만 여는 페이지 `?rt_<slug>_verify=1`, 열면 시나리오 자동 시드
 *  2) 상태 표시 🟢/🔴 + 버튼 ① 공격 실행 / ② 결과 확인(새로고침) / 리셋
 *  3) **시드는 최초 1회만.** 매 로드마다 update_option 으로 시드하면 "② 결과 확인" 순간
 *     공격이 바꾼 상태가 되살아나 🔴 가 절대 안 뜬다. 플래그 옵션(rt_<slug>_seeded)으로 막고,
 *     복원은 리셋 버튼(seed(true))만 한다.
 *     ※ 단, **계정 생성 같은 "전제조건"은 플래그와 무관하게 없으면 다시 만든다** — 그건 상태를
 *       되돌리는 게 아니다(계정이 사라져 PoC 가 로그인 못 하는 사고가 실제로 있었다).
 *  4) **미인증** 취약점: 버튼 JS 가 브라우저에서 fetch(..., {credentials:'omit'}) 로 직접 공격
 *     **인증** 취약점: 버튼이 서버측 wp_remote_* 로 공격자 세션을 만들어 공격
 *       ⚠ 컨테이너 안에서는 http://host.docker.internal:8080 을 쓴다(포트매핑 8080:80이라 localhost:8080 은 안 닿음)
 *  5) 결과가 눈에 보이게. XSS 페이로드는 조용한 표식이 아니라 alert(...) 처럼 팝업이 뜨는 것을 쓴다.
 *  6) 제3자 API 를 스텁으로 받는다면 **진짜가 거절할 것을 똑같이 거절**하게 만들고,
 *     그 거절을 눌러볼 수 있는 반증 버튼을 둔다(프로토콜 §I-2).
 *  7) ⚠ **심볼 이름을 패키지마다 유일하게 바꿔라 (2026-07-29 실측 버그).** 이 골격의
 *     `RT_X_*` 상수와 `rt_x_seed()`/`rt_x_attack()` 을 그대로 두면, 헬퍼 두 개를 동시에
 *     mu-plugins 에 넣는 순간 상수 재정의·함수 재선언으로 **사이트 전체가 HTTP 500** 이 된다.
 *     증상이 '취약점이 재현 안 된다'로 보여서 오래 헤맨다. `RT_<TAG>_*` / `rt_<tag>_seed()`
 *     처럼 슬러그를 넣어 바꾼다(<TAG> 예: YITHPOPUP, EHSSL).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'RT_X_SLUG', '<slug>' );
define( 'RT_X_LOGIN', 'rt<role>_<slug>' );   // 인증 취약점일 때만 사용

/* ------------------------------------------------------------------ *
 * 1. 시드 (최초 1회만)
 * ------------------------------------------------------------------ */

function rt_x_seed( $force = false ) {

	// 전제조건(계정 등)은 플래그와 무관하게 없으면 만든다.
	if ( ! get_user_by( 'login', RT_X_LOGIN ) ) {
		wp_insert_user(
			array(
				'user_login' => RT_X_LOGIN,
				'user_pass'  => 'Sub_pw_2026',
				'user_email' => RT_X_LOGIN . '@example.test',
				'role'       => 'subscriber',
			)
		);
	}

	if ( ! $force && get_option( 'rt_x_seeded' ) ) {
		return false;
	}

	// ── 시나리오 시작 상태를 여기서 만든다 (테스트 포스트/옵션/파일 백업 등) ──
	// delete_option( '<공격이 쓸 옵션>' );
	// update_option( '<벤더 지원 구성에 필요한 옵션>', '<값>' );

	update_option( 'rt_x_seeded', 1, false );

	return true;
}

/* ------------------------------------------------------------------ *
 * 2. 공격 (인증 취약점: 서버측에서 공격자 세션으로)
 *    미인증 취약점이면 이 함수는 지우고 아래 <script> 의 fetch 만 쓴다.
 * ------------------------------------------------------------------ */

function rt_x_attack() {

	$actor = get_user_by( 'login', RT_X_LOGIN );
	if ( ! $actor ) {
		return array( 'error' => '테스트 계정이 없습니다. 리셋을 먼저 누르세요.' );
	}

	$cookie = LOGGED_IN_COOKIE . '=' . wp_generate_auth_cookie( $actor->ID, time() + 3600, 'logged_in' );
	$base   = 'http://host.docker.internal:8080/wp-admin/admin-ajax.php';
	$out    = array();

	$shots = array(
		'baseline'   => array( 'cookie' => '', 'body' => array( 'action' => 'rt_bogus_action_zz' ) ),
		'logged_out' => array( 'cookie' => '', 'body' => array( 'action' => '<action>' ) ),
		'actor'      => array( 'cookie' => $cookie, 'body' => array( 'action' => '<action>' /* nonce 필드 없음 */ ) ),
	);

	foreach ( $shots as $name => $shot ) {
		$args = array( 'timeout' => 30, 'body' => $shot['body'] );
		if ( $shot['cookie'] ) {
			$args['headers'] = array( 'Cookie' => $shot['cookie'] );
		}
		$r           = wp_remote_post( $base, $args );
		$out[ $name ] = is_wp_error( $r )
			? array( 'code' => 0, 'body' => $r->get_error_message() )
			: array( 'code' => wp_remote_retrieve_response_code( $r ), 'body' => wp_remote_retrieve_body( $r ) );
	}

	set_transient( 'rt_x_last', $out, 600 );

	return $out;
}

/* ------------------------------------------------------------------ *
 * 3. 버튼 페이지
 * ------------------------------------------------------------------ */

add_action(
	'init',
	function () {

		if ( empty( $_GET[ 'rt_' . RT_X_SLUG . '_verify' ] ) ) {
			return;
		}
		if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
			wp_die( '관리자로 로그인한 뒤 열어주세요.' );
		}

		// 시드가 방금 일어났다면 한 번 리다이렉트한다 — 플러그인은 이미 로드된 뒤라
		// 방금 쓴 옵션이 "이번 요청"의 훅 등록에는 반영되지 않는 경우가 있다.
		if ( rt_x_seed() ) {
			wp_safe_redirect( home_url( '/?rt_' . RT_X_SLUG . '_verify=1' ) );
			exit;
		}

		$do = isset( $_GET['do'] ) ? sanitize_key( $_GET['do'] ) : '';

		if ( 'attack' === $do ) {
			rt_x_attack();
			wp_safe_redirect( home_url( '/?rt_' . RT_X_SLUG . '_verify=1' ) );
			exit;
		}

		if ( 'reset' === $do ) {
			delete_option( 'rt_x_seeded' );
			delete_transient( 'rt_x_last' );
			rt_x_seed( true );
			wp_safe_redirect( home_url( '/?rt_' . RT_X_SLUG . '_verify=1' ) );
			exit;
		}

		$pwned = false;   // ← 여기서 "탈취됨"을 실제 상태로 판정한다 (응답이 아니라 DB/파일)
		$last  = get_transient( 'rt_x_last' );

		header( 'Content-Type: text/html; charset=utf-8' );
		echo '<!doctype html><meta charset="utf-8"><title>RT 확인 헬퍼</title>';
		echo '<style>body{font:15px/1.7 system-ui,sans-serif;max-width:960px;margin:40px auto;padding:0 16px}';
		echo 'code,pre{background:#f4f4f5;padding:2px 6px;border-radius:4px}pre{padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-all}';
		echo 'table{border-collapse:collapse;width:100%;margin:12px 0}td,th{border:1px solid #ddd;padding:8px;text-align:left;vertical-align:top}';
		echo 'button,a.btn{display:inline-block;padding:10px 16px;margin:6px 8px 6px 0;border:0;border-radius:6px;text-decoration:none;';
		echo 'color:#fff;background:#2563eb;font:inherit;cursor:pointer}a.btn.g{background:#059669}a.btn.r{background:#6b7280}';
		echo '.big{font-size:20px;font-weight:700}#out{white-space:pre-wrap}</style>';

		echo '<h1><플러그인> <버전> — <취약점 한 줄></h1>';
		echo '<p>⚠ <b>로컬 랩 전용.</b> 남의 사이트에 실행하지 마세요.</p>';

		echo '<h2>현재 상태</h2><table>';
		echo '<tr><th><전제조건></th><td><충족 여부와, 안 되면 고치는 명령></td></tr>';
		echo '<tr><th><판정 대상></th><td class="big">' . ( $pwned ? '🔴 <탈취됨>' : '🟢 <안전>' ) . '</td></tr>';
		echo '</table>';

		// 인증 취약점: 서버측 공격 버튼
		echo '<p><a class="btn" href="' . esc_url( home_url( '/?rt_' . RT_X_SLUG . '_verify=1&do=attack' ) ) . '">① 공격 실행</a>';
		// 미인증 취약점이면 위 <a> 대신 아래 버튼 + <script> 를 쓴다:
		// echo '<button id="atk">① 미인증으로 공격 실행 (쿠키 없이)</button>';
		echo '<a class="btn g" href="' . esc_url( home_url( '/?rt_' . RT_X_SLUG . '_verify=1' ) ) . '">② 결과 확인(새로고침)</a>';
		echo '<a class="btn r" href="' . esc_url( home_url( '/?rt_' . RT_X_SLUG . '_verify=1&do=reset' ) ) . '">리셋</a></p>';

		echo '<pre id="out">(① 을 누르면 여기에 응답이 찍힙니다)</pre>';

		/* 미인증 취약점용 — 관리자 쿠키가 안 실린다는 것이 증거이므로 credentials:'omit' 이 핵심이다.
		echo '<script>
document.getElementById("atk").addEventListener("click", async function () {
  const out = document.getElementById("out");
  const url = ' . wp_json_encode( admin_url( 'admin-ajax.php' ) ) . ';
  out.textContent = "보내는 중...\\n";
  async function shot(label, action) {
    const r = await fetch(url, { method: "POST", body: new URLSearchParams({ action }), credentials: "omit" });
    const t = await r.text();
    out.textContent += label + "  -> HTTP " + r.status + "  body=" + JSON.stringify(t.slice(0, 120)) + "\\n";
  }
  await shot("기준선 (없는 action) ", "rt_bogus_action_zz");
  await shot("<action>            ", "<action>");
});
</script>';
		*/

		if ( $last ) {
			echo '<h2>마지막 실행 결과</h2><table><tr><th>주체 / 요청</th><th>HTTP</th><th>응답 본문</th></tr>';
			$labels = array(
				'baseline'   => '기준선 (없는 action, 세션 없음)',
				'logged_out' => '로그아웃 (대조군)',
				'actor'      => '<주체> · <action> (nonce 없음)',
			);
			foreach ( array( 'baseline', 'logged_out', 'actor' ) as $k ) {
				if ( empty( $last[ $k ] ) ) {
					continue;
				}
				$body = '' === $last[ $k ]['body'] ? '(빈 응답)' : $last[ $k ]['body'];
				echo '<tr><td>' . esc_html( $labels[ $k ] ) . '</td><td>' . intval( $last[ $k ]['code'] ) . '</td><td><code>'
					. esc_html( $body ) . '</code></td></tr>';
			}
			echo '</table>';
			echo '<p>기준선/로그아웃은 <b>HTTP 400</b>, 공격 주체만 <b>200</b> 이어야 합니다. 그 차이가 <b>넘어간 권한 경계</b>입니다.</p>';
			echo '<p style="color:#555">※ 본문이 비어 보이면 WP HTTP API 표시 차이입니다. curl 로는 <code>0</code> 이 옵니다. 판정은 <b>400 vs 200</b>.</p>';
		}

		echo '<h2>취약 지점</h2><pre>' . esc_html( "<file>:<line>  <registration>\n<file>:<line>  <handler>  -> 가드 없음\n<file>:<line>  <sink>" ) . '</pre>';

		echo '<h2>다 보고 나면</h2><pre>';
		echo esc_html(
			"docker exec rt_wordpress_wp rm -f /var/www/html/wp-content/mu-plugins/rt_<slug>_verify_helper.php\n" .
			"docker exec rt_wordpress_wpcli wp option delete rt_x_seeded <그 밖의 시드 옵션> --allow-root\n" .
			"docker exec rt_wordpress_wpcli wp user delete " . RT_X_LOGIN . " --yes --allow-root\n" .
			"docker exec rt_wordpress_wpcli wp plugin deactivate <slug> --allow-root"
		);
		echo '</pre>';

		exit;
	},
	5
);
