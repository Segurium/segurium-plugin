<?php
/**
 * Chunked backup envelope for files too big to hold in memory.
 *
 * Bytes 0..3 are the magic "SGBK", byte 4 is the version 0x02 and bytes 5..11
 * are a random nonce prefix. Frames follow, each up to 1 MiB of ciphertext and
 * a 16-byte GCM tag.
 *
 * The frames carry one gzip stream. The nonce of a frame is the prefix, the
 * frame number (32-bit big-endian) and one byte that is 1 on the last frame
 * only, so a cut, reordered or repeated frame fails its tag.
 *
 * @package Segurium
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Streams a file into an envelope and back.
 */
class Segurium_Storage_Stream {

	const VERSION     = 0x02;
	const PREFIX_LEN  = 7;
	const HEADER_LEN  = 12;
	const FRAME_BYTES = 1048576;

	// Deflate expands up to 1032 times, so one inflate step yields at most 8 MiB.
	const INFLATE_STEP = 8192;

	const GZIP_LEVEL = 1;

	/**
	 * Compress and encrypt a file into a new envelope.
	 *
	 * @param string      $source File to read.
	 * @param string      $dest   Envelope to write.
	 * @param string|null $key    32-byte key; null for the fixed key.
	 * @return array{sha256:string, bytes:int} Hash and size of the bytes read.
	 * @throws Segurium_Storage_Exception On I/O or encryption failure.
	 */
	public static function pack( string $source, string $dest, ?string $key = null ): array {
		$in = Segurium_Fs::open( $source, 'rb' );
		if ( false === $in ) {
			throw new Segurium_Storage_Exception( 'Backup source cannot be opened' );
		}
		$out = Segurium_Fs::open( $dest, 'wb' );
		if ( false === $out ) {
			Segurium_Fs::close( $in );
			throw new Segurium_Storage_Exception( 'Backup envelope cannot be created' );
		}
		try {
			return self::pack_handles( $in, $out, $key );
		} finally {
			Segurium_Fs::close( $in );
			Segurium_Fs::close( $out );
		}
	}

	/**
	 * Body of {@see pack()} over open handles.
	 *
	 * @param resource    $in  Source handle.
	 * @param resource    $out Envelope handle.
	 * @param string|null $key 32-byte key; null for the fixed key.
	 * @return array{sha256:string, bytes:int}
	 * @throws Segurium_Storage_Exception On I/O or encryption failure.
	 */
	private static function pack_handles( $in, $out, ?string $key ): array {
		try {
			$prefix = random_bytes( self::PREFIX_LEN );
		} catch ( Exception $e ) {
			throw new Segurium_Storage_Exception( esc_html( 'random_bytes failed: ' . $e->getMessage() ) );
		}
		$gzip = deflate_init( ZLIB_ENCODING_GZIP, array( 'level' => self::GZIP_LEVEL ) );
		if ( false === $gzip ) {
			throw new Segurium_Storage_Exception( 'deflate_init failed' );
		}
		self::write( $out, Segurium_Storage_Crypto::MAGIC . chr( self::VERSION ) . $prefix );

		$hash    = hash_init( 'sha256' );
		$bytes   = 0;
		$frame   = 0;
		$pending = '';
		do {
			$chunk = Segurium_Fs::get( $in, self::FRAME_BYTES );
			if ( false === $chunk ) {
				throw new Segurium_Storage_Exception( 'Backup source read failed' );
			}
			$at_end = '' === $chunk;
			hash_update( $hash, $chunk );
			$bytes += strlen( $chunk );

			$deflated = deflate_add( $gzip, $chunk, $at_end ? ZLIB_FINISH : ZLIB_NO_FLUSH );
			if ( false === $deflated ) {
				throw new Segurium_Storage_Exception( 'deflate_add failed' );
			}
			$pending .= $deflated;
			while ( isset( $pending[ self::FRAME_BYTES ] ) ) {
				self::write_frame( $out, substr( $pending, 0, self::FRAME_BYTES ), self::nonce( $prefix, $frame++, false ), $key );
				$pending = substr( $pending, self::FRAME_BYTES );
			}
		} while ( ! $at_end );
		self::write_frame( $out, $pending, self::nonce( $prefix, $frame, true ), $key );
		if ( ! fflush( $out ) ) {
			throw new Segurium_Storage_Exception( 'Backup envelope flush failed' );
		}

		return array(
			'sha256' => hash_final( $hash ),
			'bytes'  => $bytes,
		);
	}

	/**
	 * Decrypt and decompress an envelope into a sink, piece by piece.
	 *
	 * @param string             $path Envelope to read.
	 * @param callable           $sink Receives each piece; false stops the run.
	 * @param array<string|null> $keys Keys to try; null is the fixed key.
	 * @return string|null Null on success, else a reason tag of
	 *                     {@see Segurium_Storage_Backup::restore_detailed()} or `write_failed`.
	 */
	public static function unpack( string $path, callable $sink, array $keys ): ?string {
		$in = Segurium_Fs::open( $path, 'rb' );
		if ( false === $in ) {
			return 'read_failed';
		}
		try {
			return self::unpack_handle( $in, (int) Segurium_Fs::size( $path ), $sink, $keys );
		} finally {
			Segurium_Fs::close( $in );
		}
	}

	/**
	 * Body of {@see unpack()} over an open handle.
	 *
	 * @param resource           $in   Envelope handle.
	 * @param int                $size Envelope size in bytes.
	 * @param callable           $sink Receives each piece; false stops the run.
	 * @param array<string|null> $keys Keys to try.
	 */
	private static function unpack_handle( $in, int $size, callable $sink, array $keys ): ?string {
		$header = Segurium_Fs::get( $in, self::HEADER_LEN );
		if ( false === $header ) {
			return 'read_failed';
		}
		$left = $size - self::HEADER_LEN;
		if ( $left < 1 || Segurium_Storage_Crypto::MAGIC . chr( self::VERSION ) !== substr( $header, 0, 5 ) ) {
			return 'decrypt_failed';
		}
		$prefix  = substr( $header, 5 );
		$inflate = inflate_init( ZLIB_ENCODING_GZIP );
		if ( false === $inflate ) {
			return 'gzdecode_failed';
		}
		for ( $frame = 0; $left > 0; ++$frame ) {
			$want = min( $left, self::FRAME_BYTES + Segurium_Storage_Crypto::TAG_LEN );
			$body = Segurium_Fs::get( $in, $want );
			if ( false === $body || strlen( $body ) !== $want ) {
				return 'read_failed';
			}
			$left -= $want;
			$plain = null;
			foreach ( $keys as $key ) {
				$plain = $want > Segurium_Storage_Crypto::TAG_LEN
					? Segurium_Storage_Crypto::open( $body, self::nonce( $prefix, $frame, 0 === $left ), $key )
					: null;
				if ( null !== $plain ) {
					$keys = array( $key );
					break;
				}
			}
			if ( null === $plain ) {
				return 'decrypt_failed';
			}
			foreach ( str_split( $plain, self::INFLATE_STEP ) as $step ) {
				$piece = @inflate_add( $inflate, $step ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				if ( false === $piece ) {
					return 'gzdecode_failed';
				}
				if ( '' !== $piece && false === $sink( $piece ) ) {
					return 'write_failed';
				}
			}
		}
		return ZLIB_STREAM_END === inflate_get_status( $inflate ) ? null : 'gzdecode_failed';
	}

	/**
	 * Nonce of a frame.
	 *
	 * @param string $prefix Random prefix of the envelope.
	 * @param int    $frame  Frame number, from 0.
	 * @param bool   $last   Whether the frame ends the envelope.
	 */
	private static function nonce( string $prefix, int $frame, bool $last ): string {
		return $prefix . pack( 'N', $frame ) . chr( $last ? 1 : 0 );
	}

	/**
	 * Encrypt a frame and write it.
	 *
	 * @param resource    $out   Envelope handle.
	 * @param string      $plain Compressed bytes of the frame.
	 * @param string      $nonce Nonce of the frame.
	 * @param string|null $key   32-byte key; null for the fixed key.
	 * @throws Segurium_Storage_Exception On encryption or write failure.
	 */
	private static function write_frame( $out, string $plain, string $nonce, ?string $key ): void {
		$sealed = Segurium_Storage_Crypto::seal( $plain, $nonce, $key );
		if ( null === $sealed ) {
			throw new Segurium_Storage_Exception( 'Backup frame encryption failed' );
		}
		self::write( $out, $sealed );
	}

	/**
	 * Write bytes, treating a short write as a failure.
	 *
	 * @param resource $out  Open handle.
	 * @param string   $data Bytes to write.
	 * @throws Segurium_Storage_Exception On a short write, as on a full disk.
	 */
	private static function write( $out, string $data ): void {
		if ( strlen( $data ) !== Segurium_Fs::put( $out, $data ) ) {
			throw new Segurium_Storage_Exception( 'Backup envelope write failed, the disk may be full' );
		}
	}
}
