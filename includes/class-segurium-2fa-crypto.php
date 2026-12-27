<?php
/**
 * AES-256-GCM encryption helpers for 2FA TOTP secrets.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Encrypts and decrypts TOTP secrets at rest using AES-256-GCM.
 *
 * A secret is stored as `sg2:<key ID>:<hex of nonce, ciphertext, tag>` under
 * the key of the install. A value without the prefix was written under the
 * AUTH_KEY and SECURE_AUTH_KEY salts and is read, never written.
 */
class Segurium_2FA_Crypto {

	const CIPHER      = 'aes-256-gcm';
	const NONCE_LEN   = 12;
	const TAG_LEN     = 16;
	const PREFIX      = 'sg2:';
	const PURPOSE     = 'segurium-2fa-secret-v2';
	const META_SECRET = '_segurium_2fa_secret';

	/**
	 * Encrypt a plaintext string.
	 *
	 * @param string $plaintext Data to encrypt.
	 * @return string|false Stored form or false on failure.
	 */
	public static function encrypt( $plaintext ) {
		if ( ! is_string( $plaintext ) || '' === $plaintext ) {
			return false;
		}

		$key = Segurium_Storage_Key::key( self::PURPOSE, true );
		if ( null === $key ) {
			return false;
		}
		$nonce = random_bytes( self::NONCE_LEN );
		$tag   = '';

		$ct = openssl_encrypt(
			$plaintext,
			self::CIPHER,
			$key,
			OPENSSL_RAW_DATA,
			$nonce,
			$tag,
			'',
			self::TAG_LEN
		);

		if ( false === $ct ) {
			return false;
		}

		return self::PREFIX . Segurium_Storage_Key::id( $key ) . ':' . bin2hex( $nonce . $ct . $tag );
	}

	/**
	 * Decrypt a value produced by encrypt().
	 *
	 * @param string $encoded Stored form.
	 * @return string|false Plaintext or false on failure / tampered data.
	 */
	public static function decrypt( $encoded ) {
		return self::open( $encoded )['secret'];
	}

	/**
	 * Decrypt a stored value and say why a failure happened.
	 *
	 * @param mixed $encoded Stored form.
	 * @return array{secret:string|false,reason:string,legacy:bool} `reason` is '' on success, else
	 *         `empty`, `malformed`, `key_missing` (the install key that wrote the value is gone),
	 *         `decrypt_failed`, `legacy_key_unavailable` (wp-config.php defines no salts) or
	 *         `legacy_decrypt_failed` (the salts rotated, or the bytes are damaged).
	 */
	public static function open( $encoded ): array {
		if ( ! is_string( $encoded ) || '' === $encoded ) {
			return self::opened( false, 'empty', false );
		}
		if ( 0 !== strpos( $encoded, self::PREFIX ) ) {
			if ( ! defined( 'AUTH_KEY' ) || ! defined( 'SECURE_AUTH_KEY' ) ) {
				return self::opened( false, 'legacy_key_unavailable', true );
			}
			return self::opened( self::unseal( $encoded, hash( 'sha256', AUTH_KEY . SECURE_AUTH_KEY, true ) ), 'legacy_decrypt_failed', true );
		}
		$parts = explode( ':', $encoded );
		if ( 3 !== count( $parts ) ) {
			return self::opened( null, '', false );
		}
		foreach ( Segurium_Storage_Key::candidates( self::PURPOSE ) as $key ) {
			if ( hash_equals( Segurium_Storage_Key::id( $key ), $parts[1] ) ) {
				return self::opened( self::unseal( $parts[2], $key ), 'decrypt_failed', false );
			}
		}
		return self::opened( false, 'key_missing', false );
	}

	/**
	 * Move the secrets still under the salts to the key of the install.
	 * A secret the salts no longer open stays as stored.
	 *
	 * @param int $after User meta ID the pass starts after.
	 * @param int $limit Secrets per pass.
	 * @return int|null User meta ID the next pass starts after, null once no secret is left.
	 *                  `$after` itself when the pass made no progress.
	 */
	public static function rekey_batch( int $after, int $limit = 200 ): ?int {
		global $wpdb;
		$prev = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- runs before `init`, where a user query would call third-party hooks too early.
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT umeta_id, user_id, meta_value FROM %i WHERE meta_key = %s AND umeta_id > %d ORDER BY umeta_id ASC LIMIT %d', $wpdb->usermeta, self::META_SECRET, $after, $limit ) );
		$wpdb->suppress_errors( $prev );
		if ( ! is_array( $rows ) || '' !== (string) $wpdb->last_error ) {
			Segurium_Debug::log( '[segurium-2fa] SECRET_REKEY_READ_FAILED: ' . $wpdb->last_error );
			return $after;
		}
		foreach ( $rows as $row ) {
			$opened = self::open( (string) $row->meta_value );
			if ( $opened['legacy'] && false === $opened['secret'] ) {
				Segurium_Debug::log( sprintf( '[segurium-2fa] SECRET_UNREADABLE user=%d reason=%s', (int) $row->user_id, $opened['reason'] ) );
			} elseif ( $opened['legacy'] && ! self::rekey( (int) $row->user_id, (string) $row->meta_value, $opened['secret'] ) ) {
				return $after;
			}
			$after = (int) $row->umeta_id;
		}
		return count( $rows ) < $limit ? null : $after;
	}

	/**
	 * Store a secret read under the salts again, under the key of the install.
	 *
	 * @param int    $user_id WordPress user ID.
	 * @param string $stored  Value the user meta holds.
	 * @param string $secret  Plaintext of `$stored`.
	 * @return bool False when the user meta still holds `$stored`.
	 */
	public static function rekey( $user_id, $stored, $secret ) {
		$fresh = self::encrypt( $secret );
		if ( false !== $fresh ) {
			update_user_meta( (int) $user_id, self::META_SECRET, $fresh, $stored );
		}
		// A value another request changed in the meantime counts as moved.
		if ( get_user_meta( (int) $user_id, self::META_SECRET, true ) !== $stored ) {
			return true;
		}
		Segurium_Debug::log( sprintf( '[segurium-2fa] SECRET_REKEY_FAILED user=%d reason=%s', (int) $user_id, false === $fresh ? 'encrypt_failed' : 'write_failed' ) );
		return false;
	}

	/**
	 * Shape the result of open().
	 *
	 * @param string|false|null $secret Plaintext, false when the tag fails, null when the value is malformed.
	 * @param string            $reason Reason of a false `$secret`.
	 * @param bool              $legacy Whether the value was written under the salts.
	 * @return array{secret:string|false,reason:string,legacy:bool}
	 */
	private static function opened( $secret, string $reason, bool $legacy ): array {
		if ( null === $secret ) {
			$reason = 'malformed';
		} elseif ( false !== $secret ) {
			$reason = '';
		}
		return array(
			'secret' => is_string( $secret ) ? $secret : false,
			'reason' => $reason,
			'legacy' => $legacy,
		);
	}

	/**
	 * Decrypt the hex of nonce, ciphertext and tag.
	 *
	 * @param string $hex Hex-encoded nonce+ciphertext+tag.
	 * @param string $key 32-byte key.
	 * @return string|false|null Plaintext, false when the tag fails, null when `$hex` is malformed.
	 */
	private static function unseal( string $hex, string $key ) {
		if ( ! ctype_xdigit( $hex ) || 0 !== strlen( $hex ) % 2 ) {
			return null;
		}

		$raw = hex2bin( $hex );
		// Minimum length: nonce(12) + 1 byte ciphertext + tag(16) = 29.
		if ( false === $raw || strlen( $raw ) < self::NONCE_LEN + 1 + self::TAG_LEN ) {
			return null;
		}

		return openssl_decrypt(
			substr( $raw, self::NONCE_LEN, -self::TAG_LEN ),
			self::CIPHER,
			$key,
			OPENSSL_RAW_DATA,
			substr( $raw, 0, self::NONCE_LEN ),
			substr( $raw, -self::TAG_LEN )
		);
	}
}
