<?php
/**
 * Transaction Defense Class
 *
 * Completes the reCAPTCHA Enterprise Transaction defense integration by tying
 * a checkout assessment to its WooCommerce order and annotating the outcome
 * (legitimate / fraudulent) so Google's fraud model keeps learning.
 *
 * @package Google_Security_For_WordPress
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class GSWP_Transaction_Defense {

	/**
	 * Order meta key holding the assessment resource name.
	 */
	const META_ASSESSMENT = '_gswp_assessment_name';

	/**
	 * Order meta key flagging that the order has already been annotated.
	 */
	const META_ANNOTATED = '_gswp_annotated';

	/**
	 * Accepted TransactionEvent.TransactionEventType values.
	 *
	 * Copied from the recaptchaenterprise v1 discovery document (2026-11-11),
	 * minus TRANSACTION_EVENT_TYPE_UNSPECIFIED. Google rejects the whole
	 * annotation with HTTP 400 INVALID_ARGUMENT on any other value, so
	 * annotate_assessment() drops an unknown event type rather than send it.
	 *
	 * @var string[]
	 */
	const EVENT_TYPES = array(
		'MERCHANT_APPROVE',
		'MERCHANT_DENY',
		'MANUAL_REVIEW',
		'AUTHORIZATION',
		'AUTHORIZATION_DECLINE',
		'PAYMENT_CAPTURE',
		'PAYMENT_CAPTURE_DECLINE',
		'CANCEL',
		'CHARGEBACK_INQUIRY',
		'CHARGEBACK_ALERT',
		'FRAUD_NOTIFICATION',
		'CHARGEBACK',
		'CHARGEBACK_REPRESENTMENT',
		'CHARGEBACK_REVERSE',
		'REFUND_REQUEST',
		'REFUND_DECLINE',
		'REFUND',
		'REFUND_REVERSE',
	);

	/**
	 * Accepted AnnotateAssessmentRequest.Annotation values, same source.
	 *
	 * @var string[]
	 */
	const ANNOTATIONS = array( 'LEGITIMATE', 'FRAUDULENT', 'PASSWORD_CORRECT', 'PASSWORD_INCORRECT' );

	/**
	 * Constructor. Wires the annotation hooks. Inert unless WooCommerce is
	 * active, an Enterprise key is configured, and the feature is enabled.
	 */
	public function __construct() {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}
		if ( 'enterprise' !== get_option( 'gswp_key_type', 'classic' ) ) {
			return;
		}
		if ( '1' !== get_option( 'gswp_txn_defense', '0' ) ) {
			return;
		}

		// Attach the assessment captured during checkout validation to the order.
		add_action( 'woocommerce_checkout_order_processed', array( $this, 'attach_assessment' ), 10, 1 );

		// Annotate the assessment as the order's outcome becomes known.
		add_action( 'woocommerce_order_status_changed', array( $this, 'maybe_annotate' ), 10, 4 );
	}

	/**
	 * Move the stashed assessment name from the session onto the new order.
	 *
	 * @param int $order_id The order being created.
	 */
	public function attach_assessment( $order_id ) {
		if ( ! WC()->session ) {
			return;
		}

		$name = WC()->session->get( 'gswp_assessment_name' );
		$risk = WC()->session->get( 'gswp_transaction_risk' );

		// Clear the session regardless so the value never bleeds into a later order.
		WC()->session->set( 'gswp_assessment_name', null );
		WC()->session->set( 'gswp_transaction_risk', null );

		if ( empty( $name ) ) {
			return;
		}

		$order = wc_get_order( $order_id );
		if ( ! $order ) {
			return;
		}

		$order->update_meta_data( self::META_ASSESSMENT, $name );

		if ( null !== $risk && '' !== $risk ) {
			$order->add_order_note(
				sprintf(
					/* translators: %s: transaction risk score between 0 and 1. */
					__( 'reCAPTCHA Transaction defense risk score: %s', 'google-security-for-wordpress' ),
					number_format_i18n( (float) $risk, 2 )
				)
			);
		}

		$order->save();
	}

	/**
	 * Annotate the assessment when an order reaches a terminal-ish status.
	 *
	 * @param int      $order_id   Order ID.
	 * @param string   $old_status Previous status (without wc- prefix).
	 * @param string   $new_status New status (without wc- prefix).
	 * @param WC_Order $order      Order object.
	 */
	public function maybe_annotate( $order_id, $old_status, $new_status, $order ) {
		$map = array(
			// A fulfilled order is a strong legitimate signal.
			// PAYMENT_CAPTURE: 'PAYMENT_GIVEN' (pre-2.31.2) is not a Google enum value
			// and made every one of these annotations a 400.
			'completed'  => array( 'LEGITIMATE', 'PAYMENT_CAPTURE' ),
			'processing' => array( 'LEGITIMATE', 'PAYMENT_CAPTURE' ),
			// Reversed or abandoned orders are treated as fraudulent signal.
			'refunded'   => array( 'FRAUDULENT', 'REFUND' ),
			'cancelled'  => array( 'FRAUDULENT', '' ),
			'failed'     => array( 'FRAUDULENT', '' ),
		);

		if ( ! isset( $map[ $new_status ] ) ) {
			return;
		}

		if ( ! $order instanceof WC_Order ) {
			$order = wc_get_order( $order_id );
		}
		if ( ! $order ) {
			return;
		}

		$name = $order->get_meta( self::META_ASSESSMENT );
		if ( empty( $name ) ) {
			return;
		}

		// Annotate each outcome once to avoid hammering the API on status churn.
		if ( $order->get_meta( self::META_ANNOTATED ) === $new_status ) {
			return;
		}

		list( $annotation, $event_type ) = $map[ $new_status ];

		self::annotate_assessment( $name, $annotation, $event_type, $order );

		$order->update_meta_data( self::META_ANNOTATED, $new_status );
		$order->save();
	}

	/**
	 * Send an annotation for an assessment to the reCAPTCHA Enterprise API.
	 *
	 * Fails open: a network or configuration error is logged and ignored so an
	 * order's lifecycle is never blocked by the feedback call.
	 *
	 * Source-agnostic since 2.19.0: the WooCommerce order is optional context, so
	 * form providers (Gravity Forms and others) can annotate their own
	 * assessments through the same path. Without this the feedback loop — the
	 * half of Transaction Defense where Google's model actually learns — would be
	 * reachable only from WooCommerce.
	 *
	 * @param string        $name       Assessment resource name (projects/…/assessments/…).
	 * @param string        $annotation LEGITIMATE or FRAUDULENT.
	 * @param string        $event_type Optional transactionEvent eventType, or ''.
	 * @param WC_Order|null $order      Optional order to add a note to.
	 * @return bool True when Google accepted the annotation.
	 */
	public static function annotate_assessment( $name, $annotation, $event_type = '', $order = null ) {
		$api_key = get_option( 'gswp_gcp_api_key', '' );
		if ( '' === $api_key || '' === $name ) {
			return false;
		}

		if ( ! in_array( $annotation, self::ANNOTATIONS, true ) ) {
			self::log_static( 'Transaction defense annotation skipped: "' . $annotation . '" is not a valid reCAPTCHA annotation.' );
			return false;
		}

		$body = array( 'annotation' => $annotation );

		// An unknown event type would 400 the whole call and lose the
		// annotation with it. Send the verdict without the event instead.
		if ( '' !== $event_type && ! in_array( $event_type, self::EVENT_TYPES, true ) ) {
			self::log_static( 'Transaction defense annotation sent without transactionEvent: "' . $event_type . '" is not a valid TransactionEventType.' );
			$event_type = '';
		}

		if ( '' !== $event_type ) {
			$body['transactionEvent'] = array(
				'eventType' => $event_type,
				'eventTime' => gmdate( 'Y-m-d\TH:i:s\Z' ),
			);
		}

		$api_url = sprintf(
			'https://recaptchaenterprise.googleapis.com/v1/%s:annotate?key=%s',
			$name,
			rawurlencode( $api_key )
		);

		$response = wp_remote_post(
			$api_url,
			array(
				'timeout' => 10,
				'headers' => array( 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode( $body ),
			)
		);

		if ( is_wp_error( $response ) ) {
			self::log_static( 'Transaction defense annotation failed to connect: ' . $response->get_error_message() );
			return false;
		}

		$status = wp_remote_retrieve_response_code( $response );
		if ( 200 !== $status ) {
			$detail = wp_remote_retrieve_body( $response );
			self::log_static( 'Transaction defense annotation returned HTTP ' . $status . ' (' . $detail . ').' );
			return false;
		}

		if ( $order instanceof WC_Order ) {
			$order->add_order_note(
				sprintf(
					/* translators: %s: annotation label sent to Google (LEGITIMATE or FRAUDULENT). */
					__( 'reCAPTCHA Transaction defense annotated this order as %s.', 'google-security-for-wordpress' ),
					$annotation
				)
			);
		}

		return true;
	}

	/**
	 * Static logger for the source-agnostic annotation path.
	 *
	 * @param string $message Log message.
	 */
	private static function log_static( $message ) {
		GSWP_Log::warning( $message );
	}

	/**
	 * Log a warning to the WooCommerce logger when available.
	 *
	 * @param string $message Log message.
	 */
	private function log( $message ) {
		GSWP_Log::warning( $message );
	}
}
