<?php
/**
 * Landing from a link in an alert-system mail.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Reports the tab and the mail id of a landing that carries the mail marker.
 */
final class Segurium_Mail_Landing {

	const CTI_MESSAGE_TYPE = 'mail_landing';

	const MAIL_ID_ARG = 'mid';

	const CHECKOUT_ARG   = 'go';
	const CHECKOUT_VALUE = 'checkout';

	const MAIN_PAGE_SLUG = 'segurium';
	const MAIN_SCREEN_ID = 'toplevel_page_segurium';
	const TAB_PRICING    = 'pricing';

	const ERR_UNKNOWN_TAB  = 'mail_landing_unknown_tab';
	const ERR_BAD_MAIL_ID  = 'mail_landing_bad_mail_id';
	const ERR_NO_CONSENT   = 'mail_landing_no_consent';
	const ERR_NO_IID       = 'mail_landing_no_iid';
	const ERR_QUEUE_FAILED = 'mail_landing_queue_failed';

	/**
	 * Landing that waits for the end of the request: tab, then mail id.
	 *
	 * @var array{0:string,1:string}|null
	 */
	private static $pending = null;

	/**
	 * Wire the landing report. Idempotent.
	 *
	 * @return void
	 */
	public static function register_hooks() {
		add_action( 'current_screen', array( __CLASS__, 'open_checkout' ), 5, 1 );
		add_action( 'current_screen', array( __CLASS__, 'on_current_screen' ), 10, 1 );
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core WP hook
		add_filter( 'removable_query_args', array( __CLASS__, 'removable_query_args' ), 10, 1 );
	}

	/**
	 * Send a marked pricing link to the checkout, ahead of the pricing impression this load must not record.
	 *
	 * @param object|null $screen Current screen, as passed by WordPress.
	 * @return void
	 */
	public static function open_checkout( $screen ) {
		$url = self::checkout_redirect_url( $screen );
		if ( '' === $url ) {
			return;
		}
		self::on_current_screen( $screen );
		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- destination is the plugin's own checkout address, never request input.
		wp_redirect( $url );
		// The landing goes out on shutdown, and a host that cannot detach holds the redirect until then unless the header leaves now.
		if ( ! Segurium_Rest_Actions_Poke::detach_available() ) {
			flush();
		}
		exit;
	}

	/**
	 * Where a marked pricing page load should go, or '' to let the pricing page render.
	 *
	 * @param object|null $screen Current screen, as passed by WordPress.
	 * @return string
	 */
	public static function checkout_redirect_url( $screen ) {
		if ( ! is_object( $screen ) || ! isset( $screen->id ) ) {
			return '';
		}
		if ( ! Segurium_Paywall_Telemetry::is_pricing_screen( (string) $screen->id ) ) {
			return '';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Link marker set by an emailed URL, which cannot carry a nonce; it only picks the checkout over the pricing page for a user who may open both, and anything but the literal checkout is dropped.
		$marker = isset( $_GET[ self::CHECKOUT_ARG ] ) && is_string( $_GET[ self::CHECKOUT_ARG ] ) ? sanitize_key( wp_unslash( $_GET[ self::CHECKOUT_ARG ] ) ) : '';
		if ( self::CHECKOUT_VALUE !== $marker ) {
			return '';
		}
		return Segurium_Entitlements::instance()->direct_checkout_url();
	}

	/**
	 * Core strips a removable key after first paint and from list table links,
	 * so the mail id is removable on the Segurium pages only.
	 *
	 * @param array<int, string> $args Query keys core already strips.
	 * @return array<int, string>
	 */
	public static function removable_query_args( $args ) {
		global $plugin_page;
		$args = is_array( $args ) ? $args : array();
		if ( in_array( $plugin_page, array( self::MAIN_PAGE_SLUG, Segurium_Entitlements::PRICING_PAGE_SLUG ), true ) ) {
			$args[] = self::MAIL_ID_ARG;
		}
		return $args;
	}

	/**
	 * Hold a landing when a Segurium admin page loads with the whole marker.
	 * The send can wait on the cloud for seconds, so it runs once the page is out.
	 *
	 * @param object|null $screen Current screen, as passed by WordPress.
	 * @return void
	 */
	public static function on_current_screen( $screen ) {
		if ( ! is_object( $screen ) || ! isset( $screen->id ) ) {
			return;
		}
		if ( Segurium_Paywall_Telemetry::SOURCE_MAIL !== Segurium_Paywall_Telemetry::landing_source() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Mail id set by an emailed URL, which cannot carry a nonce; it changes nothing on the site, and anything but 32 hex characters is dropped.
		$mail_id = isset( $_GET[ self::MAIL_ID_ARG ] ) ? sanitize_key( wp_unslash( $_GET[ self::MAIL_ID_ARG ] ) ) : '';
		if ( '' === $mail_id ) {
			return;
		}

		if ( Segurium_Paywall_Telemetry::is_pricing_screen( (string) $screen->id ) ) {
			$tab = self::TAB_PRICING;
		} elseif ( self::MAIN_SCREEN_ID === $screen->id ) {
			$tab = Segurium::current_tab();
		} else {
			return;
		}

		self::$pending = array( $tab, $mail_id );
		add_action( 'shutdown', array( __CLASS__, 'send_pending' ), PHP_INT_MAX );
	}

	/**
	 * Shutdown handler: close the response where the host can, then send.
	 *
	 * @return void
	 */
	public static function send_pending() {
		if ( null === self::$pending ) {
			return;
		}
		list( $tab, $mail_id ) = self::$pending;
		self::$pending         = null;

		if ( Segurium_Rest_Actions_Poke::detach_available() ) {
			Segurium_Rest_Actions_Poke::detach_response();
		}
		self::record( $tab, $mail_id );
	}

	/**
	 * Validate one landing and send it to the cloud.
	 *
	 * @param string $tab     A tab of the Segurium page, or the pricing page.
	 * @param string $mail_id Mail id the link carried.
	 * @return true|WP_Error
	 */
	public static function record( $tab, $mail_id ) {
		$tab     = (string) $tab;
		$mail_id = (string) $mail_id;

		if ( self::TAB_PRICING !== $tab && ! in_array( $tab, Segurium::admin_tabs(), true ) ) {
			return new WP_Error( self::ERR_UNKNOWN_TAB );
		}
		if ( 1 !== preg_match( '/^[0-9a-f]{32}$/D', $mail_id ) ) {
			return new WP_Error( self::ERR_BAD_MAIL_ID );
		}
		if ( ! Segurium_Consent::given() ) {
			return new WP_Error( self::ERR_NO_CONSENT );
		}
		// A request without an installation id would register one, and that call blocks the page load.
		if ( null === Segurium_IID::get_iid() ) {
			return new WP_Error( self::ERR_NO_IID );
		}

		$sent = Segurium_Storage::cti_send_message(
			self::CTI_MESSAGE_TYPE,
			array(
				'tab'     => $tab,
				'mail_id' => $mail_id,
			)
		);

		return $sent ? true : new WP_Error( self::ERR_QUEUE_FAILED );
	}
}
