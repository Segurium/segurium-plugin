<?php
/**
 * Turns a PHP fatal error on a Segurium AJAX request into an enveloped error,
 * so the client can show the cause. See docs/features/ajax-envelope.md.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Answers a Segurium AJAX request that a PHP fatal error ended.
 *
 * The fatal error handler of WordPress runs before {@see on_shutdown()}, and
 * PHP skips the remaining shutdown functions when a handler runs out of memory
 * again. The output buffer therefore owns some spare memory: PHP 8.1 and later
 * drop the buffer on such an error, which frees the memory in time. PHP 7.4
 * keeps the buffer to the end and calls {@see on_output()} last.
 */
class Segurium_Ajax_Fatal {

	const CODE          = 'php_fatal';
	const RESERVE_BYTES = 1048576;

	/**
	 * Spare memory.
	 *
	 * @var string
	 */
	private $reserve;

	/**
	 * Whether the request already sent its envelope.
	 *
	 * @var bool
	 */
	private static $answered = false;

	/**
	 * Take the spare memory.
	 */
	private function __construct() {
		$this->reserve = str_repeat( '0', self::RESERVE_BYTES );
	}

	/**
	 * Watch the rest of the request.
	 *
	 * @return void
	 */
	public static function arm() {
		ob_start( array( new self(), 'on_output' ) );
		add_action( 'shutdown', array( __CLASS__, 'on_shutdown' ), PHP_INT_MIN );
	}

	/**
	 * Note that the envelope is out, and let it leave the buffer: a buffer
	 * dropped by a later error would take the answer with it.
	 *
	 * @return void
	 */
	public static function answered() {
		self::$answered = true;
		$buffer         = ob_get_status();
		if ( isset( $buffer['name'] ) && __CLASS__ . '::on_output' === $buffer['name'] ) {
			ob_end_flush();
		}
	}

	/**
	 * Send the enveloped error when a fatal ended the request unanswered.
	 * Runs before any `shutdown` callback that detaches the response.
	 *
	 * @return void
	 */
	public static function on_shutdown() {
		$response = self::response();
		if ( null !== $response ) {
			segurium_echo_envelope( $response );
		}
	}

	/**
	 * Output handler. Adds the enveloped error when the `shutdown` action
	 * never ran.
	 *
	 * @param string $buffer Buffered output.
	 * @param int    $phase  PHP_OUTPUT_HANDLER_* flags.
	 * @return string
	 */
	public function on_output( $buffer, $phase ) {
		if ( ! ( $phase & PHP_OUTPUT_HANDLER_FINAL ) || ( $phase & PHP_OUTPUT_HANDLER_CLEAN ) ) {
			return $buffer;
		}
		$this->reserve = '';
		$response      = self::response();
		return null === $response
			? $buffer
			: $buffer . SEGURIUM_AJAX_ENVELOPE_BEGIN . wp_json_encode( $response ) . SEGURIUM_AJAX_ENVELOPE_END;
	}

	/**
	 * Error payload for the fatal that ended the request, or null. Some
	 * routes serve users without admin rights, and a PHP message can quote
	 * data of the site, so those users get the error type only.
	 *
	 * @return array|null
	 */
	private static function response() {
		$error = error_get_last();
		if ( self::$answered || ! isset( $error['type'], Segurium_Scan_Runner::FATAL_ERROR_TYPES[ $error['type'] ] ) ) {
			return null;
		}
		self::$answered = true;

		$type = Segurium_Scan_Runner::FATAL_ERROR_TYPES[ $error['type'] ];
		try {
			$detail = function_exists( 'wp_get_current_user' ) && current_user_can( 'manage_options' )
				? Segurium_Scan_Runner::host_free_message( explode( "\nStack trace:", $error['message'] )[0] )
				: $type;
			/* translators: %s: PHP error message, in English. */
			$message = sprintf( __( 'PHP stopped with a fatal error: %s', 'segurium' ), $detail );
		} catch ( Throwable $e ) {
			$message = $type;
		}
		return array(
			'success' => false,
			'data'    => array(
				'code'      => self::CODE,
				'php_error' => $type,
				'message'   => $message,
			),
		);
	}
}
