<?php
/**
 * Freemius checkout prefill (Tier 1).
 *
 * Hooks into Freemius's `pricing_url` and `checkout_url` filters and
 * appends `user_email`, `user_firstname`, `user_lastname` from the
 * current WP user, plus `language`. Those land in $_GET when the pricing / checkout
 * pages load and FS_Checkout_Manager::get_query_params() forwards $_GET
 * into the iframe URL it builds for the Freemius checkout server.
 *
 * Tier 1 is UX-only — the buyer can edit any field at checkout, and we
 * never trust these values for license binding. Tier 2 (server-side
 * `user_token` for tamper-proof binding) plugs in here by replacing the
 * URL params with a freshly minted token.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Wires the Freemius URL filters that prefill the buyer's identity.
 */
final class Segurium_Checkout_Prefill {

	/**
	 * Every translation the Freemius checkout renders. The checkout shows
	 * English for any other value, regional forms such as `es_MX` included.
	 */
	const CHECKOUT_LANGUAGES = array( 'ar', 'bn', 'de', 'es', 'fr', 'he', 'hr', 'it', 'ja', 'nl', 'pl', 'sr' );

	/**
	 * Wire the Freemius filters. Called once during plugin init.
	 *
	 * Filter names follow Freemius's `fs_<tag>_<unique_affix>` convention
	 * (see fs_apply_filter() in plugin/vendor/freemius/includes/fs-core-functions.php).
	 */
	public static function register_hooks() {
		add_filter( 'fs_pricing_url_segurium', array( __CLASS__, 'append_language' ) );
		add_filter( 'fs_checkout_url_segurium', array( __CLASS__, 'append_language' ) );
		add_filter( 'fs_pricing_url_segurium', array( __CLASS__, 'append_user_data' ) );
		add_filter( 'fs_checkout_url_segurium', array( __CLASS__, 'append_user_data' ) );
		add_action( 'current_screen', array( __CLASS__, 'redirect_to_language' ), 6, 1 );
	}

	/**
	 * Append `user_email`, `user_firstname`, `user_lastname` query
	 * params to a Freemius URL based on the current WP user. Empty
	 * fields are skipped — only what the WP user record actually has.
	 *
	 * @param mixed $url Filter input from Freemius.
	 * @return mixed Filtered URL (or the original input when there's no
	 *               logged-in user / the URL isn't a non-empty string).
	 */
	public static function append_user_data( $url ) {
		if ( ! is_string( $url ) || '' === $url ) {
			return $url;
		}

		$user = wp_get_current_user();
		if ( 0 === (int) $user->ID ) {
			return $url;
		}

		$params = array();
		if ( ! empty( $user->user_email ) ) {
			$params['user_email'] = $user->user_email;
		}
		if ( ! empty( $user->user_firstname ) ) {
			$params['user_firstname'] = $user->user_firstname;
		}
		if ( ! empty( $user->user_lastname ) ) {
			$params['user_lastname'] = $user->user_lastname;
		}

		return add_query_arg( $params, $url );
	}

	/**
	 * Append `language` so the checkout opens in the wp-admin language.
	 *
	 * @param mixed $url Filter input from Freemius.
	 * @return mixed Filtered URL, or the input when the checkout lacks the language.
	 */
	public static function append_language( $url ) {
		if ( ! is_string( $url ) || '' === $url ) {
			return $url;
		}

		$language = strtolower( explode( '_', (string) determine_locale() )[0] );
		if ( ! in_array( $language, self::CHECKOUT_LANGUAGES, true ) ) {
			return $url;
		}

		return add_query_arg( 'language', $language, $url );
	}

	/**
	 * Send a pricing page that lacks `language`, as the Upgrade menu item links it, to the same address with one.
	 *
	 * @param object|null $screen Current screen, as passed by WordPress.
	 * @return void
	 */
	public static function redirect_to_language( $screen ) {
		$url = self::language_redirect_url( $screen );
		if ( '' === $url ) {
			return;
		}
		if ( headers_sent() ) {
			Segurium_Debug::log( '[segurium-checkout-prefill] language redirect skipped: code=headers_sent' );
			return;
		}
		if ( wp_safe_redirect( $url ) ) {
			exit;
		}
		Segurium_Debug::log( '[segurium-checkout-prefill] language redirect skipped: code=redirect_refused' );
	}

	/**
	 * Where a pricing page load should go to gain `language`, or '' to let the page render.
	 *
	 * @param object|null $screen Current screen, as passed by WordPress.
	 * @return string
	 */
	public static function language_redirect_url( $screen ) {
		if ( ! is_object( $screen ) || ! isset( $screen->id ) || ! Segurium_Paywall_Telemetry::is_pricing_screen( (string) $screen->id ) ) {
			return '';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Presence of the checkout language on the pricing address, which a menu link cannot sign; it only picks a same-page redirect and changes nothing on the site.
		if ( isset( $_GET['language'] ) || Segurium_Checkout_Telemetry::is_checkout_load() ) {
			return '';
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		if ( ! in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
			return '';
		}
		$current = remove_query_arg( 'language' );
		$target  = self::append_language( $current );
		if ( $target === $current ) {
			return '';
		}
		$target = wp_validate_redirect( $target, '' );
		if ( '' === $target ) {
			Segurium_Debug::log( '[segurium-checkout-prefill] language redirect skipped: code=target_refused' );
		}

		return $target;
	}
}
