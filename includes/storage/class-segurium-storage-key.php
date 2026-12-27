<?php
/**
 * Key of the install, behind the site-data backups and the two-factor secrets.
 *
 * The secret is the `SEGURIUM_ENCRYPTION_KEY` constant of wp-config.php, which
 * the plugin writes on first use. wp_options holds copies, newest first and
 * separated by a space: sealed under the auth salt once the constant exists,
 * plain on an install whose wp-config.php refuses the write. A copy no key
 * opens stays in the row, since a restored salt opens such a copy again.
 *
 * @package Segurium
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Source, derivation and wp-config.php line of the install key.
 */
class Segurium_Storage_Key {

	const CONSTANT       = 'SEGURIUM_ENCRYPTION_KEY';
	const OPTION         = 'segurium_encryption_key';
	const OPTION_SALT_ID = 'segurium_salt_key_id';
	const MIN_LENGTH     = 32;
	const SEALED         = 'sealed:';
	const MAX_COPIES     = 4;

	const SOURCE_CONSTANT = 'constant';
	const SOURCE_DATABASE = 'database';

	/**
	 * Line the constant goes above. A translated wp-config.php lacks the English comment.
	 */
	const ANCHOR = '/^[ \t]*(?:\/\*[^\r\n]*stop editing|(?:require|include)(?:_once)?\b[^\r\n;]*wp-settings\.php)/mi';

	/**
	 * Stand-ins for the constant and for the path of wp-config.php. Tests only.
	 *
	 * @var array{constant?:string,config?:string}
	 */
	private static $stub = array();

	/**
	 * Replace the constant and the wp-config.php path. Tests only.
	 *
	 * @param array{constant?:string,config?:string} $stub Stand-ins; an absent entry reads the real value.
	 */
	public static function stub( array $stub ): void {
		self::$stub = $stub;
	}

	/**
	 * The secret in use: the constant, else the newest copy the install can read. Creates none.
	 *
	 * @return string '' when the install has no key yet.
	 */
	public static function secret(): string {
		$secret = self::defined_secret();
		if ( '' !== $secret ) {
			return $secret;
		}
		$stored = self::stored_secrets( Segurium_Storage_Settings::get_string( self::OPTION ) );
		return isset( $stored[0] ) ? $stored[0] : '';
	}

	/**
	 * Where {@see secret()} comes from.
	 *
	 * @return string SOURCE_CONSTANT, SOURCE_DATABASE, or '' without a key.
	 */
	public static function source(): string {
		if ( '' !== self::defined_secret() ) {
			return self::SOURCE_CONSTANT;
		}
		return '' !== self::secret() ? self::SOURCE_DATABASE : '';
	}

	/**
	 * The secret in use, created on the first call of an install. The option
	 * holds a new secret in plain until a request loads the constant: an
	 * opcode cache can hide a fresh wp-config.php for a while.
	 *
	 * @return string '' when no secret could be read or stored.
	 */
	public static function ensure(): string {
		$secret = self::secret();
		if ( '' !== $secret ) {
			return $secret;
		}
		try {
			$fresh = self::store_fresh( bin2hex( random_bytes( 32 ) ) );
		} catch ( Exception $e ) {
			Segurium_Debug::log( '[segurium-key] KEY_CREATE_FAILED: ' . $e->getMessage() );
			return '';
		}
		if ( '' === $fresh ) {
			Segurium_Debug::log( '[segurium-key] KEY_CREATE_FAILED: the option row did not take a key' );
			return '';
		}
		$code = self::write_constant( $fresh );
		if ( '' !== $code && 'key_invalid' !== $code ) {
			Segurium_Debug::log( '[segurium-key] KEY_KEPT_IN_DATABASE: ' . $code );
		}
		return $fresh;
	}

	/**
	 * The 32-byte key of one purpose.
	 *
	 * @param string $purpose Label that separates the keys of two features.
	 * @param bool   $create  Create the secret of the install when none exists.
	 * @return string|null Null without a secret.
	 */
	public static function key( string $purpose, bool $create = false ): ?string {
		$secret = $create ? self::ensure() : self::secret();
		return '' === $secret ? null : self::derive( $purpose, $secret );
	}

	/**
	 * Keys that may have written data of one purpose, the key in use first.
	 *
	 * @param string $purpose Label passed to {@see key()}.
	 * @return array<int, string>
	 */
	public static function candidates( string $purpose ): array {
		$keys = array();
		foreach ( self::stored_secrets( Segurium_Storage_Settings::get_string( self::OPTION ) ) as $secret ) {
			$keys[] = self::derive( $purpose, $secret );
		}
		if ( '' !== self::defined_secret() ) {
			array_unshift( $keys, self::derive( $purpose, self::defined_secret() ) );
		}
		return array_values( array_unique( $keys ) );
	}

	/**
	 * Check value stored next to a ciphertext.
	 *
	 * @param string $key 32-byte key.
	 * @return string 16 hex digits.
	 */
	public static function id( string $key ): string {
		return substr( hash_hmac( 'sha256', 'segurium-key-id', $key ), 0, 16 );
	}

	/**
	 * Keep both holders of the secret in step: write the constant from the
	 * newest copy when wp-config.php lacks the line, and seal a copy under
	 * the auth salt once this process sees the constant.
	 *
	 * @return string '' when nothing is left to do, else the code of the step that failed:
	 *                a code of {@see write_constant()}, `wp_config_cached` (the file holds the
	 *                line and an opcode cache hides the constant), `key_seal_failed` or
	 *                `key_copy_write_failed`.
	 */
	public static function settle(): string {
		$row    = Segurium_Storage_Settings::get_string( self::OPTION );
		$secret = self::defined_secret();
		if ( '' === $secret ) {
			$stored = self::stored_secrets( $row );
			if ( ! isset( $stored[0] ) ) {
				return '';
			}
			$code = self::write_constant( $stored[0] );
			return 'wp_config_constant_present' === $code && self::config_holds( $stored[0] ) ? 'wp_config_cached' : $code;
		}
		$keep   = array();
		$sealed = false;
		foreach ( self::entries( $row ) as $entry ) {
			if ( ! hash_equals( $secret, self::unsealed( $entry ) ) ) {
				$keep[] = $entry;
			} elseif ( ! $sealed && 0 === strpos( $entry, self::SEALED ) ) {
				$keep[] = $entry;
				$sealed = true;
			}
		}
		if ( ! $sealed ) {
			$copy = self::sealed( $secret );
			if ( '' === $copy ) {
				return 'key_seal_failed';
			}
			array_unshift( $keep, $copy );
		}
		$next = implode( ' ', array_slice( $keep, 0, self::MAX_COPIES ) );
		if ( $next === $row ) {
			return '';
		}
		try {
			if ( '' === $row ) {
				Segurium_Storage_Settings::insert_raw( self::OPTION, $next );
			} else {
				Segurium_Storage_Settings::swap_raw( self::OPTION, $row, $next );
			}
		} catch ( Segurium_Storage_Exception $e ) {
			Segurium_Debug::log( '[segurium-key] KEY_COPY_WRITE_FAILED: ' . $e->getMessage() );
			return 'key_copy_write_failed';
		}
		return '';
	}

	/**
	 * Add the constant to wp-config.php.
	 *
	 * @param string $secret 64 hex digits.
	 * @return string '' when written, else `key_invalid`, `wp_config_not_found`,
	 *                `wp_config_read_failed`, `wp_config_not_writable`,
	 *                `wp_config_lock_failed`, `wp_config_constant_present`,
	 *                `wp_config_no_anchor`, `wp_config_parse_failed` or
	 *                `wp_config_write_failed`.
	 */
	public static function write_constant( string $secret ): string {
		return 1 === preg_match( '/\A[0-9a-f]{64}\z/', $secret ) ? self::edit_config( $secret ) : 'key_invalid';
	}

	/**
	 * Blank the line {@see write_constant()} wrote in wp-config.php. A
	 * constant in any other shape belongs to the owner and stays.
	 *
	 * @return string '' when no such line is left, else a code of {@see write_constant()}.
	 */
	public static function remove_constant(): string {
		return self::edit_config( '' );
	}

	/**
	 * Record which salt key the install holds, once. Envelopes under the salt
	 * key carry no check value of their own.
	 */
	public static function note_salt(): void {
		$key = Segurium_Storage_Crypto::site_key();
		if ( null !== $key && '' === Segurium_Storage_Settings::get_string( self::OPTION_SALT_ID ) ) {
			Segurium_Storage_Settings::set( self::OPTION_SALT_ID, self::id( $key ) );
		}
	}

	/**
	 * Whether the salts rotated after {@see note_salt()} recorded them.
	 */
	public static function salt_changed(): bool {
		$noted = Segurium_Storage_Settings::get_string( self::OPTION_SALT_ID );
		$key   = Segurium_Storage_Crypto::site_key();
		return '' !== $noted && null !== $key && ! hash_equals( $noted, self::id( $key ) );
	}

	/**
	 * The secret wp-config.php defines.
	 *
	 * @return string '' when the constant is absent or shorter than MIN_LENGTH.
	 */
	private static function defined_secret(): string {
		if ( array_key_exists( 'constant', self::$stub ) ) {
			$value = self::$stub['constant'];
		} else {
			$value = defined( self::CONSTANT ) ? constant( self::CONSTANT ) : '';
		}
		return is_string( $value ) && strlen( $value ) >= self::MIN_LENGTH ? $value : '';
	}

	/**
	 * The secrets of an option value the install can read, newest first.
	 *
	 * @param string $row Option value.
	 * @return array<int, string>
	 */
	private static function stored_secrets( string $row ): array {
		return array_values( array_filter( array_map( array( __CLASS__, 'unsealed' ), self::entries( $row ) ), 'strlen' ) );
	}

	/**
	 * The copies of an option value: each 64 hex digits, or `sealed:` and hex.
	 *
	 * @param string $row Option value.
	 * @return array<int, string>
	 */
	private static function entries( string $row ): array {
		return preg_match_all( '/(?<!\S)(?:[0-9a-f]{64}|' . self::SEALED . '[0-9a-f]+)(?!\S)/', $row, $found ) ? $found[0] : array();
	}

	/**
	 * Read the secret out of one copy.
	 *
	 * @param string $entry 64 hex digits, or a copy sealed under the auth salt.
	 * @return string '' when the install cannot read the copy.
	 */
	private static function unsealed( string $entry ): string {
		if ( 0 !== strpos( $entry, self::SEALED ) ) {
			return $entry;
		}
		$hex  = substr( $entry, strlen( self::SEALED ) );
		$salt = Segurium_Storage_Crypto::site_key();
		if ( null === $salt || 0 !== strlen( $hex ) % 2 ) {
			return '';
		}
		$secret = Segurium_Storage_Crypto::decrypt( (string) hex2bin( $hex ), null, $salt );
		return null !== $secret && strlen( $secret ) >= self::MIN_LENGTH ? $secret : '';
	}

	/**
	 * Seal a secret under the auth salt, for the option row.
	 *
	 * @param string $secret Secret of the install.
	 * @return string '' when the salts are not loaded or the encryption fails.
	 */
	private static function sealed( string $secret ): string {
		$salt   = Segurium_Storage_Crypto::site_key();
		$cipher = null === $salt ? null : Segurium_Storage_Crypto::encrypt( $secret, null, $salt );
		return null === $cipher ? '' : self::SEALED . bin2hex( $cipher );
	}

	/**
	 * Put a new secret first in the option row.
	 *
	 * @param string $fresh New secret.
	 * @return string The newest secret the row holds now: `$fresh`, or one another
	 *                request stored first. '' when the row took no key.
	 * @throws Segurium_Storage_Exception When a query fails.
	 */
	private static function store_fresh( string $fresh ): string {
		if ( Segurium_Storage_Settings::insert_raw( self::OPTION, $fresh ) ) {
			return $fresh;
		}
		$row    = (string) Segurium_Storage_Settings::get_raw( self::OPTION );
		$stored = self::stored_secrets( $row );
		// Without loaded salts a sealed copy is unread, not lost.
		if ( isset( $stored[0] ) || null === Segurium_Storage_Crypto::site_key() ) {
			return isset( $stored[0] ) ? $stored[0] : '';
		}
		$next = implode( ' ', array_slice( array_merge( array( $fresh ), self::entries( $row ) ), 0, self::MAX_COPIES ) );
		if ( ! Segurium_Storage_Settings::swap_raw( self::OPTION, $row, $next ) ) {
			$stored = self::stored_secrets( (string) Segurium_Storage_Settings::get_raw( self::OPTION ) );
			return isset( $stored[0] ) ? $stored[0] : '';
		}
		Segurium_Debug::log( '[segurium-key] KEY_REPLACED: no key opens the stored copies' );
		return $fresh;
	}

	/**
	 * Whether wp-config.php carries the written line with this secret.
	 *
	 * @param string $secret 64 hex digits.
	 */
	private static function config_holds( string $secret ): bool {
		$path  = self::config_path();
		$bytes = '' === $path ? false : Segurium_Fs::read( $path );
		return false !== $bytes && 1 === preg_match( "/^[ \t]*define\( '" . self::CONSTANT . "', '" . preg_quote( $secret, '/' ) . "' \);/m", $bytes );
	}

	/**
	 * Derive the key of one purpose from a secret.
	 *
	 * @param string $purpose Label of the feature.
	 * @param string $secret  Secret of the install.
	 * @return string 32 raw bytes.
	 */
	private static function derive( string $purpose, string $secret ): string {
		return hash_hmac( 'sha256', $purpose, $secret, true );
	}

	/**
	 * Path of the wp-config.php WordPress loaded.
	 *
	 * @return string '' when neither place holds the file.
	 */
	private static function config_path(): string {
		if ( array_key_exists( 'config', self::$stub ) ) {
			return (string) self::$stub['config'];
		}
		// phpcs:ignore -- segurium-wporg-abspath: wp-config.php sits at the WordPress root or one directory up, as wp-load.php resolves it.
		$root = ABSPATH;
		if ( is_file( $root . 'wp-config.php' ) ) {
			return $root . 'wp-config.php';
		}
		$parent = dirname( $root );
		return is_file( $parent . '/wp-config.php' ) && ! is_file( $parent . '/wp-settings.php' ) ? $parent . '/wp-config.php' : '';
	}

	/**
	 * Add or blank the line in wp-config.php. The edit happens in place on
	 * one locked handle: a rename would change owner and mode of the file,
	 * and a truncate before the write would leave an empty file on a full
	 * disk. Only the bytes from the first changed one are written.
	 *
	 * @param string $secret Secret to add; '' blanks the line the plugin wrote.
	 * @return string '' when the file holds the wanted bytes, else a code of {@see write_constant()}.
	 */
	private static function edit_config( string $secret ): string {
		$path = self::config_path();
		if ( '' === $path ) {
			return 'wp_config_not_found';
		}
		$handle = Segurium_Fs::open( $path, 'r+b' );
		if ( false === $handle ) {
			return false === Segurium_Fs::read( $path ) ? 'wp_config_read_failed' : 'wp_config_not_writable';
		}
		try {
			if ( ! Segurium_Fs::flock( $handle, LOCK_EX ) ) {
				return 'wp_config_lock_failed';
			}
			$before = self::slurp( $handle );
			if ( null === $before ) {
				return 'wp_config_read_failed';
			}
			$code  = '';
			$after = self::edited( $before, $secret, $code );
			if ( null === $after ) {
				return $code;
			}
			if ( ! self::parses( $before ) || ! self::parses( $after ) ) {
				return 'wp_config_parse_failed';
			}
			$same = strspn( $before ^ $after, "\0" );
			if ( ! self::overwrite( $handle, $after, $same ) ) {
				self::overwrite( $handle, $before, $same );
				return 'wp_config_write_failed';
			}
		} finally {
			Segurium_Fs::flock( $handle, LOCK_UN );
			Segurium_Fs::close( $handle );
		}
		if ( function_exists( 'opcache_invalidate' ) ) {
			@opcache_invalidate( $path, true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns when opcache.restrict_api shuts the call out.
		}
		return '';
	}

	/**
	 * The bytes of wp-config.php with the line added, or blanked. Spaces take
	 * the place of a blanked line, so no byte after the line moves and no
	 * moment of the write leaves a stale tail behind the end of the file.
	 *
	 * @param string $before Bytes the file holds.
	 * @param string $secret Secret to add; '' blanks the line the plugin wrote.
	 * @param string $code   Set to the reason when the file stays; '' when no edit is needed.
	 * @return string|null Null when the file stays as written.
	 */
	private static function edited( string $before, string $secret, string &$code ): ?string {
		if ( '' === $secret ) {
			$after = preg_replace_callback(
				"/^[ \t]*define\( '" . self::CONSTANT . "', '[0-9a-f]{64}' \);[^\r\n]*/m",
				static function ( $line ) {
					return str_repeat( ' ', strlen( $line[0] ) );
				},
				$before,
				1
			);
			return $after === $before ? null : $after;
		}
		if ( false !== strpos( $before, self::CONSTANT ) ) {
			$code = 'wp_config_constant_present';
			return null;
		}
		if ( 1 !== preg_match( self::ANCHOR, $before, $match, PREG_OFFSET_CAPTURE ) ) {
			$code = 'wp_config_no_anchor';
			return null;
		}
		$at   = (int) $match[0][1];
		$line = sprintf( "define( '%s', '%s' ); // Segurium encryption key. Keep this line: backups and two-factor logins need it.", self::CONSTANT, $secret );
		$line = $line . ( false !== strpos( $before, "\r\n" ) ? "\r\n" : "\n" );
		return substr( $before, 0, $at ) . $line . substr( $before, $at );
	}

	/**
	 * Read an open file from its start.
	 *
	 * @param resource $handle Handle open for reading.
	 * @return string|null Null when the read fails.
	 */
	private static function slurp( $handle ): ?string {
		$bytes = rewind( $handle ) ? stream_get_contents( $handle ) : false;
		return false === $bytes ? null : $bytes;
	}

	/**
	 * Write the bytes of a file from an offset on, cut the file to their
	 * length and read the result back.
	 *
	 * @param resource $handle Handle open for reading and writing.
	 * @param string   $bytes  Bytes the file should hold.
	 * @param int      $from   Offset of the first byte to write; the bytes before are in place.
	 * @return bool True when the file holds `$bytes`.
	 */
	private static function overwrite( $handle, string $bytes, int $from ): bool {
		$tail = (string) substr( $bytes, $from );
		return 0 === fseek( $handle, $from )
			&& strlen( $tail ) === Segurium_Fs::put( $handle, $tail )
			&& ftruncate( $handle, strlen( $bytes ) )
			&& fflush( $handle )
			&& self::slurp( $handle ) === $bytes;
	}

	/**
	 * Whether PHP parses the source. True without the tokenizer extension.
	 *
	 * @param string $php Source of a PHP file.
	 */
	private static function parses( string $php ): bool {
		if ( ! function_exists( 'token_get_all' ) ) {
			return true;
		}
		try {
			token_get_all( $php, TOKEN_PARSE );
		} catch ( ParseError $e ) {
			return false;
		}
		return true;
	}
}
