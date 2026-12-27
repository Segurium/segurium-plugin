<?php
/**
 * Events of the checkout path: plan button, checkout open, checkout return, Plans tab button.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Reads the first three events from the pricing screen's own page loads and
 * takes the fourth from the browser.
 */
final class Segurium_Checkout_Telemetry {

	const TYPE_PLAN_BUTTON = 'plan_button_pressed';
	const TYPE_OPENED      = 'checkout_opened';
	const TYPE_RETURNED    = 'checkout_returned';
	const TYPE_PLANS_TAB   = 'plans_tab_button_pressed';

	const AJAX_ACTION = 'segurium_plans_tab_button';

	const RETURN_ARG    = 'checkout_return';
	const RETURN_UNPAID = 'unpaid';

	const ERR_BAD_PLAN       = 'checkout_event_bad_plan';
	const ERR_BAD_PRICING_ID = 'checkout_event_bad_pricing_id';
	const ERR_NO_CONSENT     = 'checkout_event_no_consent';
	const ERR_NO_IID         = 'checkout_event_no_iid';
	const ERR_QUEUE_FAILED   = 'checkout_event_queue_failed';

	/**
	 * Events that wait for the end of the request: method name, then arguments.
	 *
	 * @var array<int, array{0:string,1:array}>
	 */
	private static $pending = array();

	/**
	 * Message types this class sends.
	 *
	 * @return array<int, string>
	 */
	public static function message_types() {
		return array( self::TYPE_PLAN_BUTTON, self::TYPE_OPENED, self::TYPE_RETURNED, self::TYPE_PLANS_TAB );
	}

	/**
	 * Wire the page-load events and the cancel link marker. Idempotent.
	 *
	 * @return void
	 */
	public static function register_hooks() {
		add_action( 'current_screen', array( __CLASS__, 'on_current_screen' ), 10, 1 );
		add_filter( 'fs_pricing_url_segurium', array( __CLASS__, 'mark_cancel_url' ), 20, 1 );
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core WP hook
		add_filter( 'removable_query_args', array( __CLASS__, 'removable_query_args' ), 10, 1 );
	}

	/**
	 * Hold the events of one pricing screen load. The checkout load redirects
	 * to the vendor, so the send runs once the response is out.
	 *
	 * @param object|null $screen Current screen, as passed by WordPress.
	 * @return void
	 */
	public static function on_current_screen( $screen ) {
		if ( ! is_object( $screen ) || ! isset( $screen->id ) ) {
			return;
		}
		if ( ! Segurium_Paywall_Telemetry::is_pricing_screen( (string) $screen->id ) ) {
			return;
		}

		if ( ! self::is_checkout_load() ) {
			if ( self::RETURN_UNPAID === self::query_arg( self::RETURN_ARG ) ) {
				self::defer( 'record_returned', array( false ) );
			}
			return;
		}

		if ( self::is_process_redirect() ) {
			if ( wp_verify_nonce( self::query_arg( '_wpnonce' ), self::checkout_redirect_nonce_action() ) ) {
				self::defer( 'record_returned', array( true ) );
			}
			return;
		}

		// Only the vendor pricing page names a price row, so a checkout link
		// built anywhere else opens the checkout with no plan button behind it.
		$pricing_id = self::query_arg( 'pricing_id' );
		if ( '' !== $pricing_id ) {
			self::defer( 'record_plan_button', array( self::query_arg( 'plan_name' ), $pricing_id ) );
		}
		self::defer( 'record_opened', array() );
	}

	/**
	 * The vendor builds the checkout's cancel link from the pricing URL while
	 * it opens the checkout, so a marker added there comes back on that link only.
	 *
	 * @param mixed $url Filter input from the billing SDK.
	 * @return mixed
	 */
	public static function mark_cancel_url( $url ) {
		if ( ! is_string( $url ) || '' === $url ) {
			return $url;
		}
		if ( Segurium_Entitlements::PRICING_PAGE_SLUG !== self::query_arg( 'page' ) ) {
			return $url;
		}
		if ( ! self::is_checkout_load() || self::is_process_redirect() ) {
			return $url;
		}
		return add_query_arg( self::RETURN_ARG, self::RETURN_UNPAID, $url );
	}

	/**
	 * Core strips the marker after first paint, so a reload reports no second return.
	 *
	 * @param array<int, string> $args Query keys core already strips.
	 * @return array<int, string>
	 */
	public static function removable_query_args( $args ) {
		global $plugin_page;
		$args = is_array( $args ) ? $args : array();
		if ( Segurium_Entitlements::PRICING_PAGE_SLUG === $plugin_page ) {
			$args[] = self::RETURN_ARG;
		}
		return $args;
	}

	/**
	 * Shutdown handler: close the response where the host can, then send.
	 *
	 * @return void
	 */
	public static function send_pending() {
		$pending       = self::$pending;
		self::$pending = array();
		if ( array() === $pending ) {
			return;
		}

		if ( Segurium_Rest_Actions_Poke::detach_available() ) {
			Segurium_Rest_Actions_Poke::detach_response();
		}
		foreach ( $pending as $call ) {
			$result = call_user_func_array( array( __CLASS__, $call[0] ), $call[1] );
			if ( is_wp_error( $result ) && self::ERR_NO_CONSENT !== $result->get_error_code() ) {
				Segurium_Debug::log( '[segurium-checkout-telemetry] ' . $call[0] . ' refused: code=' . $result->get_error_code() );
			}
		}
	}

	/**
	 * A plan button of the vendor pricing page.
	 *
	 * @param string $plan       Plan name the vendor page sent.
	 * @param string $pricing_id Vendor id of the price row, which fixes the seat count.
	 * @return true|WP_Error
	 */
	public static function record_plan_button( $plan, $pricing_id ) {
		$plan       = (string) $plan;
		$pricing_id = (string) $pricing_id;

		if ( 1 !== preg_match( '/^[a-z0-9_-]{1,32}$/D', $plan ) ) {
			return new WP_Error( self::ERR_BAD_PLAN );
		}
		if ( 1 !== preg_match( '/^[0-9]{1,12}$/D', $pricing_id ) ) {
			return new WP_Error( self::ERR_BAD_PRICING_ID );
		}

		return self::send_event(
			self::TYPE_PLAN_BUTTON,
			array(
				'plan'       => $plan,
				'pricing_id' => (int) $pricing_id,
			)
		);
	}

	/**
	 * The browser was sent to the vendor checkout.
	 *
	 * @return true|WP_Error
	 */
	public static function record_opened() {
		return self::send_event( self::TYPE_OPENED, '' );
	}

	/**
	 * The browser came back from the vendor checkout.
	 *
	 * @param bool $paid Whether the checkout ended in a purchase.
	 * @return true|WP_Error
	 */
	public static function record_returned( $paid ) {
		return self::send_event( self::TYPE_RETURNED, array( 'paid' => $paid ? 1 : 0 ) );
	}

	/**
	 * The upgrade button on the Plans tab.
	 *
	 * @return true|WP_Error
	 */
	public static function record_plans_tab_button() {
		return self::send_event( self::TYPE_PLANS_TAB, '' );
	}

	/**
	 * AJAX shim for the Plans tab button. The central dispatcher verifies the
	 * nonce and the capability before this runs; both are repeated here because
	 * the handler must stand on its own when read in isolation.
	 *
	 * @return void
	 */
	public static function ajax_plans_tab_button() {
		check_ajax_referer( Segurium_Paywall_Telemetry::NONCE_ACTION, 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			segurium_send_json_error( array( 'message' => __( 'Unauthorized', 'segurium' ) ), 403 );
		}

		$result = self::record_plans_tab_button();
		if ( is_wp_error( $result ) ) {
			segurium_send_json_error( array( 'error_code' => $result->get_error_code() ), 503 );
		}

		segurium_send_json_success( array( 'recorded' => true ) );
	}

	/**
	 * Queue one event for the end of the request.
	 *
	 * @param string $method One of the record_* methods.
	 * @param array  $args   Its arguments.
	 * @return void
	 */
	private static function defer( $method, array $args ) {
		self::$pending[] = array( $method, $args );
		add_action( 'shutdown', array( __CLASS__, 'send_pending' ), PHP_INT_MAX );
	}

	/**
	 * Hand one event to the message queue, behind the consent and installation id gates.
	 *
	 * @param string       $type    One of message_types().
	 * @param array|string $payload Fields of the event, or '' for none.
	 * @return true|WP_Error
	 */
	private static function send_event( $type, $payload ) {
		if ( ! Segurium_Consent::given() ) {
			return new WP_Error( self::ERR_NO_CONSENT );
		}
		// A request without an installation id would register one, and that call blocks the page load.
		if ( null === Segurium_IID::get_iid() ) {
			return new WP_Error( self::ERR_NO_IID );
		}

		$sent = Segurium_Storage::cti_send_message( $type, $payload );

		return $sent ? true : new WP_Error( self::ERR_QUEUE_FAILED );
	}

	/**
	 * One routing flag of the current request, or '' when absent or not a string.
	 *
	 * @param string $key Query key.
	 * @return string
	 */
	private static function query_arg( $key ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Routing flags the vendor pricing page and checkout put on the URL, which cannot carry a nonce of ours; they only label a page load, and the paid return counts only with the vendor's own nonce.
		return isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) ? sanitize_text_field( wp_unslash( $_GET[ $key ] ) ) : '';
	}

	/**
	 * Whether the billing SDK answers this request with the checkout, not the pricing page.
	 *
	 * @return bool
	 */
	public static function is_checkout_load() {
		return 'true' === self::query_arg( 'checkout' );
	}

	/**
	 * Whether the vendor checkout is handing a finished purchase back.
	 *
	 * @return bool
	 */
	private static function is_process_redirect() {
		return in_array( strtolower( self::query_arg( 'process_redirect' ) ), array( '1', 'true' ), true );
	}

	/**
	 * Nonce action the billing SDK signs its checkout return with.
	 *
	 * @return string
	 */
	private static function checkout_redirect_nonce_action() {
		return ( defined( 'SEGURIUM_FS_SLUG' ) ? SEGURIUM_FS_SLUG : 'segurium' ) . '_checkout_redirect';
	}
}
