<?php
// Fake-WP harness for GSWP_Log L2 batching semantics. Not shipped.
define( 'ABSPATH', __DIR__ );
$GLOBALS['opt'] = array();
$GLOBALS['writes'] = 0;
$GLOBALS['shutdown'] = array();
function get_option( $k, $d = false ) { return array_key_exists( $k, $GLOBALS['opt'] ) ? $GLOBALS['opt'][ $k ] : $d; }
function update_option( $k, $v, $a = null ) { $GLOBALS['writes']++; $GLOBALS['opt'][ $k ] = $v; return true; }
function delete_option( $k ) { unset( $GLOBALS['opt'][ $k ] ); }
require __DIR__ . '/../../includes/class-gswp-log.php';

// no WooCommerce, no error_log noise: keep quiet-ish
// 1. warnings batch; one write at shutdown
GSWP_Log::warning( 'w1' );
GSWP_Log::warning( 'w2' );
if ( $GLOBALS['writes'] !== 0 ) { echo "FAIL: warning batch wrote early\n"; exit( 1 ); }
GSWP_Log::flush_tail(); // stands in for the registered shutdown flush
if ( $GLOBALS['writes'] !== 1 ) { echo "FAIL: shutdown did not flush exactly once\n"; exit( 1 ); }
$t = get_option( 'gswp_log_tail' );
if ( count( $t ) !== 2 || $t[0]['message'] !== 'w1' || $t[1]['message'] !== 'w2' ) { echo "FAIL: order/lost entries\n"; exit( 1 ); }

// 2. error flushes immediately (writes == previous + 1 right away)
$w = $GLOBALS['writes'];
GSWP_Log::error( 'e1' );
if ( $GLOBALS['writes'] !== $w + 1 ) { echo "FAIL: error did not flush immediately\n"; exit( 1 ); }
$t = get_option( 'gswp_log_tail' );
if ( $t[2]['message'] !== 'e1' || $t[2]['level'] !== 'error' ) { echo "FAIL: error entry bad\n"; exit( 1 ); }

// 3. tail() sees queued lines before shutdown
GSWP_Log::warning( 'w3' );
$seen = GSWP_Log::tail( 10 );
if ( $seen[0]['message'] !== 'w3' ) { echo "FAIL: tail() blind to batch\n"; exit( 1 ); }

// 4. cap: 60 appends -> stored tail == last 50; batch-size trigger fires once
$GLOBALS['opt'] = array(); $GLOBALS['writes'] = 0;
for ( $i = 1; $i <= 60; $i++ ) { GSWP_Log::warning( 'n' . $i ); }
$early = $GLOBALS['writes'];
if ( $early < 1 ) { echo "FAIL: 60-line batch never hit the cap trigger\n"; exit( 1 ); }
GSWP_Log::flush_tail();
$t = get_option( 'gswp_log_tail' );
if ( count( $t ) !== 50 || $t[0]['message'] !== 'n11' || $t[49]['message'] !== 'n60' ) { echo "FAIL: cap/order " . count( $t ) . " first=" . $t[0]['message'] . " last=" . $t[49]['message'] . "\n"; exit( 1 ); }

// 4b. stored tail pinned at cap does NOT force a write per append (the L2 win)
$GLOBALS['opt'] = array(); $GLOBALS['writes'] = 0;
$pinned = array();
for ( $i = 1; $i <= 50; $i++ ) { $pinned[] = array( 'time' => $i, 'level' => 'warning', 'message' => 'p' . $i ); }
$GLOBALS['opt']['gswp_log_tail'] = $pinned;
for ( $i = 1; $i <= 9; $i++ ) { GSWP_Log::warning( 'q' . $i ); }
if ( $GLOBALS['writes'] !== 0 ) { echo "FAIL: cap-pinned store forced {$GLOBALS['writes']} early writes\n"; exit( 1 ); }
GSWP_Log::flush_tail();
$t = get_option( 'gswp_log_tail' );
if ( count( $t ) !== 50 || $t[0]['message'] !== 'p10' || $t[49]['message'] !== 'q9' ) { echo "FAIL: cap-pinned final content\n"; exit( 1 ); }

// 5. JSON-string option tolerated by both reader paths (was silently zeroed before)
$GLOBALS['opt']['gswp_log_tail'] = json_encode( array( array( 'time' => 1, 'level' => 'warning', 'message' => 'legacy' ) ) );
GSWP_Log::warning( 'after' );
GSWP_Log::flush_tail(); // stands in for the registered shutdown flush
$t = get_option( 'gswp_log_tail' );
if ( ! is_array( $t ) || $t[0]['message'] !== 'legacy' || $t[1]['message'] !== 'after' ) { echo "FAIL: JSON-tail not preserved\n"; exit( 1 ); }
$t2 = GSWP_Log::tail( 5 );
if ( $t2[0]['message'] !== 'after' ) { echo "FAIL: tail() on JSON legacy\n"; exit( 1 ); }

// 6. begin_immediate
$GLOBALS['opt'] = array(); $GLOBALS['writes'] = 0;
GSWP_Log::begin_immediate();
GSWP_Log::warning( 'cron1' );
if ( $GLOBALS['writes'] !== 1 ) { echo "FAIL: immediate mode\n"; exit( 1 ); }

// 7. clear drops batch too
GSWP_Log::warning( 'x' );
GSWP_Log::clear();
if ( get_option( 'gswp_log_tail', null ) !== null ) { echo "FAIL: clear left option\n"; exit( 1 ); }
GSWP_Log::flush_tail(); // stands in for the registered shutdown flush
if ( get_option( 'gswp_log_tail', null ) !== null ) { echo "FAIL: shutdown re-created after clear\n"; exit( 1 ); }

echo "ALL LOG HARNESS CHECKS PASS (writes total: {$GLOBALS['writes']})\n";
