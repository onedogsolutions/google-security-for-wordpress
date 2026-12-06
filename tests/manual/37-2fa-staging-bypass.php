<?php
// GSWP 2FA test 37 — staging-bypass diagnostic. Read-only; changes nothing.
//
// Answers, for THIS box, the question "is the second factor going to be
// asked here, and why?" — the field-diagnosis half of
// docs/plans/PLAN-2fa-staging-bypass.md. Run on staging AND production and
// compare.
//
//   wp eval-file tests/manual/37-2fa-staging-bypass.php

global $wpdb;

echo "=== GSWP 2FA staging-bypass diagnostic ===\n";
echo 'Site: ' . home_url() . ' | WP ' . get_bloginfo( 'version' ) . "\n";
echo 'Plugin version: ' . ( defined( 'GSWP_VERSION' ) ? GSWP_VERSION : 'NOT LOADED' ) . "\n";

if ( ! class_exists( 'GSWP_Two_Factor' ) || version_compare( GSWP_VERSION, '2.35.0', '<' ) ) {
	echo "ABORT: plugin not active or older than 2.35.0 (the release that ships the non-production bypass and this diagnostic).\n";
	return;
}

$yes = function ( $b ) {
	return $b ? 'YES' : 'no';
};

echo "\n--- Options ---\n";
echo '2FA master switch (gswp_2fa_enabled):      ' . ( GSWP_Two_Factor::is_feature_enabled() ? 'ON' : 'OFF (2FA is off here wholesale - nothing else in this report matters)' ) . "\n";
echo 'Origin binding (gswp_2fa_env_binding):     ' . $yes( GSWP_Two_Factor::env_binding_enabled() ) . "\n";
echo 'Bypass via env type (…nonprod_env):        ' . $yes( '1' === get_option( 'gswp_2fa_bypass_nonprod_env', '1' ) ) . "\n";
echo 'Bypass host patterns (…bypass_hosts):      ' . ( (string) get_option( 'gswp_2fa_bypass_hosts', '' ) === '' ? '(none)' : get_option( 'gswp_2fa_bypass_hosts' ) ) . "\n";
echo 'db_version:                                ' . var_export( get_option( 'gswp_db_version' ), true ) . " (backfill already ran on a matching version when this equals GSWP_VERSION)\n";

echo "\n--- Host identity ---\n";
echo 'home option:       ' . get_option( 'home' ) . "\n";
echo 'siteurl option:    ' . get_option( 'siteurl' ) . "\n";
echo 'WP_HOME constant:  ' . ( defined( 'WP_HOME' ) ? WP_HOME : '(not set)' ) . "\n";
echo 'current_site_origin(): ' . ( ( $o = GSWP_Two_Factor::current_site_origin() ) === '' ? '(EMPTY - origin checks cannot work, see RC4)' : $o ) . "\n";
echo 'environment type:  ' . ( function_exists( 'wp_get_environment_type' ) ? wp_get_environment_type() : 'n/a (WP < 5.5)' ) . "\n";

echo "\n--- Bypass verdict (this box, right now) ---\n";
$reason = GSWP_Two_Factor::bypass_reason();
echo 'second_factor_bypassed(): ' . ( $reason === '' ? 'NO - the second factor is enforced here' : 'YES - rule: ' . $reason ) . "\n";

echo "\n--- Enrolled users ---\n";
$enrolled = get_users(
	array(
		'meta_query' => array( // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
			array(
				'key'   => GSWP_Two_Factor::META_ENABLED,
				'value' => '1',
			),
		),
	)
);
if ( empty( $enrolled ) ) {
	echo "(no enrolled users on this box)\n";
}
$counts = array(
	'native'     => 0,
	'foreign'    => 0,
	'stamped_here' => 0,
	'unstamped'  => 0,
);
$origin = GSWP_Two_Factor::current_site_origin();
foreach ( $enrolled as $u ) {
	$u_origin = (string) get_user_meta( $u->ID, GSWP_Two_Factor::META_ORIGIN, true );
	if ( '' === $u_origin ) {
		$class            = 'UNSTAMPED — grandfathered, the production code works here (RC3; backfill never ran with this box as the origin site)';
		$counts['unstamped'] ++;
	} elseif ( $u_origin === $origin ) {
		if ( ! empty( get_user_meta( $u->ID, GSWP_Two_Factor::META_GRACE_RESET_ORIGIN, true ) ) ) {
			// Re-stamped after a detected move: enrolment happened on this box.
			$class            = 'NATIVE (re-enrolled here)';
			$counts['native'] ++;
		} else {
			$class            = 'STAMPED-HERE — either enrolled on this box, or the backfill ran here first and self-stamped (RC1/RC2: this is why staging still enforces 2FA with the production code)';
			$counts['stamped_here'] ++;
		}
	} else {
		$class            = 'FOREIGN (enrolled on "' . $u_origin . '") — treated as unenrolled HERE: password-only sign-in, re-enrolment expected';
		$counts['foreign'] ++;
	}
	printf( "  #%-4d %-24s %-28s %s\n", $u->ID, $u->user_login, $u_origin === '' ? '(no origin)' : $u_origin, $class );
}
echo 'Summary: ' . wp_json_encode( $counts ) . "\n";

echo "\n--- Decision tree ---\n";
$home_host = strtolower( (string) wp_parse_url( get_option( 'home' ), PHP_URL_HOST ) );
if ( $reason !== '' ) {
	echo "This box IS bypassed ({$reason}). If 2FA is still being asked anyway, the plugin build predates 2.35.0 or the master switch state differs between this report and the login attempt.\n";
} elseif ( $counts['stamped_here'] > 0 ) {
	echo "RC1/RC2 match: enrolments are stamped with THIS host. Fix: the bypass above (declare this box non-production via WP_ENVIRONMENT_TYPE=staging, or add its host to the bypass patterns), and/or clear the poisoned stamps:\n";
	echo "  wp db query \"DELETE FROM {$wpdb->usermeta} WHERE meta_key IN ('gswp_2fa_origin','gswp_2fa_grace_start','gswp_2fa_grace_reset_origin')\"  (then the cloned production secret reads foreign and falls open to password+re-enrolment)\n";
} elseif ( $counts['unstamped'] > 0 ) {
	echo "RC3 match: enrolments carry no origin stamp, so they are grandfathered and the production code works here. Same fixes; note deleting stamps re-creates exactly this state, so prefer the bypass.\n";
} elseif ( $counts['foreign'] > 0 && $counts['native'] === 0 && $counts['stamped_here'] === 0 ) {
	echo "Origin detection IS working on this box: every enrolment reads foreign, so logins here are password-only until users re-enrol. (If the operator still reads this as 'broken', the durable answer is the bypass — re-enrolment on staging legitimately turns 2FA back on by design.)\n";
}
if ( defined( 'WP_HOME' ) && strpos( WP_HOME, 'staging' ) === false && strpos( $home_host, 'staging' ) !== false ) {
	echo "Note: the DB says staging but the WP_HOME constant overrides home to " . WP_HOME . " — origin identity follows the constant (RC4).\n";
}
echo "\nDone. Nothing was written. Compare this output between production and staging; the two 'current_site_origin' values and the per-user classification are the whole story.\n";
