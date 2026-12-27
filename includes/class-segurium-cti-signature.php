<?php
/**
 * Verify Ed25519 signatures attached to CTI responses.
 *
 * A network-adjacent attacker (compromised CA, DNS hijack, rogue TLS
 * proxy) could previously substitute CTI response bodies for the four
 * endpoints whose bytes the plugin persists as remediation content.
 * CTI now signs those bodies with Ed25519; this class rejects any
 * response whose signature does not verify against the bundled public
 * key.
 *
 * Wire format emitted by CTI:
 *   X-Segurium-Signature:            base64 (no padding) of the signature
 *   X-Segurium-Signature-Timestamp:  unix seconds (decimal)
 *   X-Segurium-Signature-Key-Id:     e.g. "v1"
 *   canonical blob = b"segurium-sig-v1\n" + ts + b"\n" + sha256_hex(body)
 *   X-Segurium-Signature-V2 (calls to the site only): v2 blob, see verify_site_call()
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Ed25519 verifier for CTI response bodies.
 */
class Segurium_CTI_Signature {

	const HEADER_SIG       = 'x-segurium-signature';
	const HEADER_TIMESTAMP = 'x-segurium-signature-timestamp';
	const HEADER_KEY_ID    = 'x-segurium-signature-key-id';
	const HEADER_SIG_V2    = 'x-segurium-signature-v2';
	const CANONICAL_PREFIX = "segurium-sig-v1\n";

	const CANONICAL_PREFIX_V2 = "segurium-sig-v2\n";
	/**
	 * Max clock-skew tolerance in seconds. Caps the replay window; the
	 * ±300 s slack covers a minute of NTP drift plus WP Cron's minute
	 * granularity without being generous enough to be useful to an
	 * attacker with a recorded response.
	 */
	const TIMESTAMP_SKEW_SECS = 300;

	/**
	 * Trust list — `key_id => base64(no-pad) public key`. Ship two
	 * entries during a rotation window so a plugin that hasn't upgraded
	 * yet still verifies CTI responses signed by the new key (and vice
	 * versa).
	 *
	 * NOTE: the public key below was generated alongside the CTI
	 * private seed. Operator deploys the matching
	 * seed to CTI; there is no credential here — this value is
	 * inherently public.
	 *
	 * @return array<string, string>
	 */
	public static function trust_list(): array {
		$bundled = array(
			'v1' => 'VkLruUJklvyJBtz4ALCVMmYbPPP5h9/YwrTDd6whY8Y',
		);
		/**
		 * Override the trust list of CTI signing keys. Intended for test
		 * harnesses — production sites should never filter this.
		 *
		 * @param array<string, string> $bundled Key-id => base64 (no-pad) pub key.
		 */
		$out = apply_filters( 'segurium_cti_signature_trust_list', $bundled ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- prefix is `segurium_`
		return is_array( $out ) && ! empty( $out ) ? $out : $bundled;
	}

	/**
	 * Verify the signature on an HTTP response returned by
	 * `wp_remote_*`. Returns `true` when the signature is valid,
	 * otherwise a descriptive `WP_Error`.
	 *
	 * The caller is responsible for reading the body with
	 * `wp_remote_retrieve_body( $response )` AFTER this function
	 * returns true — the response object is the authoritative source
	 * for both headers and body bytes.
	 *
	 * @param array|mixed $response wp_remote_* response (associative array).
	 * @param string      $label    Endpoint label for error messages / logs.
	 * @return true|WP_Error
	 */
	public static function verify_response( $response, string $label = 'service' ) {
		if ( ! is_array( $response ) ) {
			return new WP_Error(
				'cti_signature_no_response',
				/* translators: %s: endpoint label */
				sprintf( __( 'Segurium Cloud (%s): no response to verify.', 'segurium' ), $label )
			);
		}

		$sig_b64 = (string) wp_remote_retrieve_header( $response, self::HEADER_SIG );
		$ts_str  = (string) wp_remote_retrieve_header( $response, self::HEADER_TIMESTAMP );
		$key_id  = (string) wp_remote_retrieve_header( $response, self::HEADER_KEY_ID );
		$body    = (string) wp_remote_retrieve_body( $response );

		return self::verify_signature( $sig_b64, $ts_str, $key_id, $body, $label );
	}

	/**
	 * Core v1 Ed25519 verification over already-extracted header values
	 * and body bytes, used for CTI → plugin response bodies. Calls CTI
	 * makes to the site go through {@see self::verify_site_call()}.
	 * Returns `true` on a valid signature, else a descriptive `WP_Error`.
	 *
	 * @param string $sig_b64 Base64 (padded or no-pad) signature.
	 * @param string $ts_str  Decimal unix-seconds timestamp string.
	 * @param string $key_id  Signing key id (must be in the trust list).
	 * @param string $body    Exact body bytes the signature covers.
	 * @param string $label   Endpoint label for error messages / logs.
	 * @return true|WP_Error
	 */
	public static function verify_signature( string $sig_b64, string $ts_str, string $key_id, string $body, string $label = 'service' ) {
		$detail = '';
		$code   = self::failure_code( $sig_b64, $ts_str, $key_id, $body, self::CANONICAL_PREFIX, $detail );
		return '' === $code ? true : self::error( $code, $detail, $label, $key_id );
	}

	/**
	 * Verify the v2 signature on a call CTI made to this site. The signed
	 * bytes name the route and this install.
	 *
	 * @param string $sig_b64 Base64 (padded or no-pad) v2 signature.
	 * @param string $ts_str  Decimal unix-seconds timestamp string.
	 * @param string $key_id  Signing key id (must be in the trust list).
	 * @param string $body    Exact body bytes the signature covers.
	 * @param string $purpose Route the call must be meant for.
	 * @return true|WP_Error
	 */
	public static function verify_site_call( string $sig_b64, string $ts_str, string $key_id, string $body, string $purpose ) {
		$detail = '';
		$code   = self::site_call_failure_code( $sig_b64, $ts_str, $key_id, $body, $purpose, $detail );
		return '' === $code ? true : self::error( $code, $detail, $purpose, $key_id );
	}

	/**
	 * {@see self::verify_site_call()} without translation calls, for code
	 * that runs before the text domain may load.
	 *
	 * @param string $sig_b64 Base64 (padded or no-pad) v2 signature.
	 * @param string $ts_str  Decimal unix-seconds timestamp string.
	 * @param string $key_id  Signing key id (must be in the trust list).
	 * @param string $body    Exact body bytes the signature covers.
	 * @param string $purpose Route the call must be meant for.
	 * @return bool
	 */
	public static function is_valid_site_call( string $sig_b64, string $ts_str, string $key_id, string $body, string $purpose ): bool {
		$detail = '';
		return '' === self::site_call_failure_code( $sig_b64, $ts_str, $key_id, $body, $purpose, $detail );
	}

	/**
	 * Build the WP_Error for a failed check.
	 *
	 * @param string $code   Failure code from {@see self::failure_code()}.
	 * @param string $detail Clock skew in seconds, or the libsodium error text.
	 * @param string $label  Endpoint label for error messages / logs.
	 * @param string $key_id Key id from the signature header.
	 * @return WP_Error
	 */
	private static function error( string $code, string $detail, string $label, string $key_id ): WP_Error {
		switch ( $code ) {
			case 'cti_signature_missing':
				/* translators: %s: endpoint label */
				$message = sprintf( __( 'Segurium Cloud (%s): missing signature headers.', 'segurium' ), $label );
				break;
			case 'cti_signature_untrusted_key':
				$message = sprintf(
					/* translators: 1: endpoint label, 2: key id from the signature header */
					__( 'Segurium Cloud (%1$s): signed with an untrusted key "%2$s".', 'segurium' ),
					$label,
					$key_id
				);
				break;
			case 'cti_signature_bad_trust_list':
				$message = __( 'Signature trust list is corrupt — public key failed to decode.', 'segurium' );
				break;
			case 'cti_signature_bad_signature':
				$message = sprintf(
					/* translators: %s: endpoint label */
					__( 'Segurium Cloud (%s): signature header malformed.', 'segurium' ),
					$label
				);
				break;
			case 'cti_signature_bad_timestamp':
				$message = sprintf(
					/* translators: %s: endpoint label */
					__( 'Segurium Cloud (%s): signature timestamp malformed.', 'segurium' ),
					$label
				);
				break;
			case 'cti_signature_stale':
				$message = sprintf(
					/* translators: 1: endpoint label, 2: skew in seconds */
					__( 'Segurium Cloud (%1$s): signature timestamp is %2$d seconds out of range.', 'segurium' ),
					$label,
					(int) $detail
				);
				break;
			case 'cti_signature_sodium_error':
				$message = sprintf(
					/* translators: 1: endpoint label, 2: error message */
					__( 'Segurium Cloud (%1$s): libsodium rejected the signature (%2$s).', 'segurium' ),
					$label,
					$detail
				);
				break;
			default:
				$message = sprintf(
					/* translators: %s: endpoint label */
					__( 'Segurium Cloud (%s): signature did not verify.', 'segurium' ),
					$label
				);
		}

		return new WP_Error( $code, $message );
	}

	/**
	 * {@see self::verify_signature()} without translation calls, for code
	 * that runs before the text domain may load.
	 *
	 * @param string $sig_b64 Base64 (padded or no-pad) signature.
	 * @param string $ts_str  Decimal unix-seconds timestamp string.
	 * @param string $key_id  Signing key id (must be in the trust list).
	 * @param string $body    Exact body bytes the signature covers.
	 * @return bool
	 */
	public static function is_valid( string $sig_b64, string $ts_str, string $key_id, string $body ): bool {
		$detail = '';
		return '' === self::failure_code( $sig_b64, $ts_str, $key_id, $body, self::CANONICAL_PREFIX, $detail );
	}

	/**
	 * {@see self::failure_code()} over the v2 bytes for this install.
	 *
	 * @param string $sig_b64 Base64 (padded or no-pad) v2 signature.
	 * @param string $ts_str  Decimal unix-seconds timestamp string.
	 * @param string $key_id  Signing key id (must be in the trust list).
	 * @param string $body    Exact body bytes the signature covers.
	 * @param string $purpose Route the call must be meant for.
	 * @param string $detail  Out: clock skew in seconds, or the libsodium error text.
	 * @return string Error code, or '' when the signature verifies.
	 */
	private static function site_call_failure_code( string $sig_b64, string $ts_str, string $key_id, string $body, string $purpose, string &$detail ): string {
		$iid    = (string) Segurium_IID::get_iid();
		$prefix = self::CANONICAL_PREFIX_V2 . $purpose . "\n" . $iid . "\n";
		$code   = self::failure_code( $sig_b64, $ts_str, $key_id, $body, $prefix, $detail );
		return ( 'cti_signature_invalid' === $code && '' === $iid ) ? 'cti_signature_no_iid' : $code;
	}

	/**
	 * Run every check and name the first one that fails.
	 *
	 * @param string $sig_b64 Base64 (padded or no-pad) signature.
	 * @param string $ts_str  Decimal unix-seconds timestamp string.
	 * @param string $key_id  Signing key id (must be in the trust list).
	 * @param string $body    Exact body bytes the signature covers.
	 * @param string $prefix  Canonical bytes that precede the timestamp.
	 * @param string $detail  Out: clock skew in seconds, or the libsodium error text.
	 * @return string Error code, or '' when the signature verifies.
	 */
	private static function failure_code( string $sig_b64, string $ts_str, string $key_id, string $body, string $prefix, string &$detail ): string {
		if ( '' === $sig_b64 || '' === $ts_str || '' === $key_id ) {
			return 'cti_signature_missing';
		}

		$trust = self::trust_list();
		if ( ! isset( $trust[ $key_id ] ) ) {
			return 'cti_signature_untrusted_key';
		}

		$pub = self::b64_decode( $trust[ $key_id ] );
		if ( false === $pub || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen( $pub ) ) {
			return 'cti_signature_bad_trust_list';
		}

		$sig = self::b64_decode( $sig_b64 );
		if ( false === $sig || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $sig ) ) {
			return 'cti_signature_bad_signature';
		}

		if ( ! preg_match( '/^[0-9]+$/', $ts_str ) ) {
			return 'cti_signature_bad_timestamp';
		}
		$skew = abs( time() - (int) $ts_str );
		if ( $skew > self::TIMESTAMP_SKEW_SECS ) {
			$detail = (string) $skew;
			return 'cti_signature_stale';
		}

		$canonical = $prefix . $ts_str . "\n" . hash( 'sha256', $body );

		try {
			$ok = sodium_crypto_sign_verify_detached( $sig, $canonical, $pub );
		} catch ( \SodiumException $e ) {
			$detail = $e->getMessage();
			return 'cti_signature_sodium_error';
		}

		return $ok ? '' : 'cti_signature_invalid';
	}

	/**
	 * Tolerant base64 decode: CTI emits `STANDARD_NO_PAD`, but be lenient
	 * with padded variants a MITM-free hop might introduce. The encoded
	 * form is also lowercase-sensitive so a case-insensitive compare is
	 * never appropriate here.
	 *
	 * @param string $input Encoded input.
	 * @return string|false
	 */
	private static function b64_decode( string $input ) {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- verifying signature, strict=true below.
		$decoded = base64_decode( $input, true );
		if ( false === $decoded ) {
			$padded = $input . str_repeat( '=', ( 4 - strlen( $input ) % 4 ) % 4 );
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- strict=true below.
			$decoded = base64_decode( $padded, true );
		}
		return $decoded;
	}
}
