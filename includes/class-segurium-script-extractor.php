<?php
/**
 * Script elements inside a stored field value.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Finds the script elements of one field value and the bytes that name each one.
 */
final class Segurium_Script_Extractor {

	const PLAIN      = 'plain';
	const SERIALIZED = 'serialized';
	const BASE64     = 'base64';
	const JSON       = 'json';
	const ESCAPE     = 'escape';
	const ENTITY     = 'entity';
	const URL        = 'url';

	/**
	 * Bytes in lower case that every `<script` of a form holds. The SQL
	 * filter of the walk lets a row through on the same bytes.
	 */
	const MARKS = array(
		self::JSON   => array( 'u003cscript' ),
		self::ESCAPE => array( 'u003cscript', 'x3cscript' ),
		self::ENTITY => array( 'lt;script', '60;script', '3c;script' ),
		self::URL    => array( '%3cscript' ),
	);

	const TOKENS = array(
		self::JSON   => '~\\\\(?:u[dD][89abAB][0-9a-fA-F]{2}\\\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)~s',
		self::ESCAPE => '~\\\\(?:x[0-9a-fA-F]{2}|u[dD][89abAB][0-9a-fA-F]{2}\\\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|["\'\\\\/nrt])~',
		self::ENTITY => '~&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z][a-zA-Z0-9]{1,31});~',
		self::URL    => '~%[0-9a-fA-F]{2}~',
	);

	const MIN_BASE64_CHARS = 12;
	const SPACE            = " \t\n\r\f";
	const MAX_DEPTH        = 2;
	const MAP_RECORD       = 16;
	const NONE             = array(
		'scripts' => array(),
		'sources' => array(),
	);

	/**
	 * The scripts of one field value.
	 *
	 * @param string   $value Field value as stored.
	 * @param string[] $forms Forms the read decodes: JSON, ESCAPE, ENTITY, URL, BASE64.
	 * @return array{encoding:string,scripts:array<string,string>,sources:array<string,string>}
	 *         Identities by SHA-256, in order of appearance: `scripts` of the inline scripts, `sources` of the external ones.
	 */
	public static function field( $value, array $forms ) {
		$value = (string) $value;
		$lower = self::lower( $value );
		$marks = self::marks_from( $forms );
		if ( false === self::hit( $lower, 0, $marks ) ) {
			$decoded = in_array( self::BASE64, $forms, true ) ? self::base64( $value ) : '';
			$low     = self::lower( $decoded );
			$found   = '' !== $decoded && false !== strpos( $low, '<script' );
			return array( 'encoding' => $found ? self::BASE64 : self::PLAIN ) + ( $found ? self::scripts( self::found( $decoded, $low, array(), false ) ) : self::NONE );
		}
		$encoding = self::shape( $value, $forms );
		return array( 'encoding' => $encoding ) + self::read( $value, $lower, $encoding, $forms, self::MAX_DEPTH );
	}

	/**
	 * The bytes in lower case that mark a `<script` in the forms a read decodes,
	 * the literal tag aside.
	 *
	 * @param string[] $forms Forms.
	 * @return string[]
	 */
	public static function marks( array $forms ) {
		$marks = array();
		foreach ( array_intersect_key( self::MARKS, array_flip( $forms ) ) as $list ) {
			$marks = array_merge( $marks, $list );
		}
		return array_values( array_unique( $marks ) );
	}

	/**
	 * The field value without one script, or with the cleaned code inside
	 * each element of an inline script. The result is checked: it parses
	 * again where the value parsed, the script is gone, the cleaned script is
	 * there and every other script reads as before.
	 *
	 * @param string   $value   Field value as stored.
	 * @param string[] $forms   As for {@see field()}.
	 * @param string   $sha256  SHA-256 of the identity of the script.
	 * @param string   $cleaned '' removes each element; else the code that takes the place of the inline script.
	 * @param bool     $source  Whether the script is an external one, named by its address.
	 * @return string|WP_Error The code names the check that failed.
	 */
	public static function rewrite( $value, array $forms, $sha256, $cleaned, $source = false ) {
		$value   = (string) $value;
		$cleaned = (string) $cleaned;
		if ( $source && '' !== $cleaned ) {
			return new WP_Error( 'cleaned_unsupported', 'an external script takes no cleaned version' );
		}
		$map    = $source ? 'sources' : 'scripts';
		$before = self::field( $value, $forms );
		if ( ! isset( $before[ $map ][ $sha256 ] ) ) {
			return new WP_Error( 'script_gone', 'the value holds no element of the script' );
		}
		if ( '' !== $cleaned && '' === trim( $cleaned ) ) {
			return new WP_Error( 'cleaned_blank', 'the cleaned version holds whitespace only' );
		}
		if ( '' !== $cleaned && hash( 'sha256', $cleaned ) === $sha256 ) {
			return new WP_Error( 'cleaned_unchanged', 'the cleaned version equals the script' );
		}
		$edit = array(
			'sha'     => $sha256,
			'source'  => (bool) $source,
			'cleaned' => $cleaned,
			'count'   => 0,
			'fault'   => '',
		);
		if ( self::BASE64 === $before['encoding'] ) {
			$decoded = self::base64( $value );
			$new     = base64_encode( self::apply( $decoded, self::cuts( $decoded, self::found( $decoded, self::lower( $decoded ), array(), false ), $edit ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- writes a base64 value back in its own encoding.
		} else {
			$new = self::apply( $value, self::edit( $value, self::lower( $value ), $before['encoding'], $forms, self::MAX_DEPTH, $edit ) );
		}
		if ( '' !== $edit['fault'] ) {
			return new WP_Error( $edit['fault'], 'the rewrite fails the check ' . $edit['fault'] );
		}
		$expect = array_intersect_key( $before, self::NONE );
		unset( $expect[ $map ][ $sha256 ] );
		if ( '' !== $cleaned ) {
			$expect[ $map ][ hash( 'sha256', $cleaned ) ] = $cleaned;
		}
		$after = array_intersect_key( self::field( $new, $forms ), self::NONE );
		foreach ( array_keys( self::NONE ) as $kind ) {
			ksort( $expect[ $kind ] );
			ksort( $after[ $kind ] );
			$expect[ $kind ] = array_keys( $expect[ $kind ] );
			$after[ $kind ]  = array_keys( $after[ $kind ] );
		}
		if ( 0 === $edit['count'] || $expect !== $after ) {
			return new WP_Error( 'rewrite_unverified', 'the scripts of the rewritten value are not the expected ones' );
		}
		return $new;
	}

	/**
	 * Encoding of a value that holds `<script`.
	 *
	 * @param string   $value Value.
	 * @param string[] $forms Forms the read decodes.
	 * @return string
	 */
	private static function shape( $value, array $forms ) {
		if ( is_serialized( $value ) ) {
			return self::SERIALIZED;
		}
		return in_array( self::JSON, $forms, true ) && self::looks_json( $value ) ? self::JSON : self::PLAIN;
	}

	/**
	 * Scripts of a value, each string of a serialized or JSON value apart,
	 * a JSON string decoded. A `<script` outside every string reads the value as a whole.
	 *
	 * @param string   $value    Value.
	 * @param string   $lower    The value in ASCII lower case.
	 * @param string   $encoding Encoding of the value.
	 * @param string[] $forms    Forms the read decodes.
	 * @param int      $depth    Levels of strings still to open.
	 * @return array{scripts:array<string,string>,sources:array<string,string>}
	 */
	private static function read( $value, $lower, $encoding, array $forms, $depth ) {
		$ranges = self::PLAIN === $encoding || $depth < 1 ? null : self::ranges( $value, $lower, $encoding, $forms );
		if ( null === $ranges ) {
			return self::scripts( self::found( $value, $lower, $forms, self::JSON === $encoding ) );
		}
		$found = self::NONE;
		foreach ( $ranges as $range ) {
			$text = (string) substr( $value, $range[0], $range[1] - $range[0] );
			if ( self::JSON === $encoding ) {
				$text = self::decode( $text, self::JSON )[0];
			}
			foreach ( self::read( $text, self::lower( $text ), self::shape( $text, $forms ), $forms, $depth - 1 ) as $kind => $identities ) {
				$found[ $kind ] += $identities;
			}
		}
		return $found;
	}

	/**
	 * The cuts that edit the script in a value, read as {@see read()} reads it.
	 *
	 * @param string   $value    Value.
	 * @param string   $lower    The value in ASCII lower case.
	 * @param string   $encoding Encoding of the value.
	 * @param string[] $forms    Forms the read decodes.
	 * @param int      $depth    Levels of strings still to open.
	 * @param array    $edit     The edit: `sha`, `source`, `cleaned`, and the `count` and `fault` it sets.
	 * @return array[] Cuts `[from, to, bytes]` in order: the bytes take the place of the value from `from` to `to`.
	 */
	private static function edit( $value, $lower, $encoding, array $forms, $depth, array &$edit ) {
		$ranges = self::PLAIN === $encoding || $depth < 1 ? null : self::ranges( $value, $lower, $encoding, $forms );
		if ( null === $ranges ) {
			$cuts = self::cuts( $value, self::found( $value, $lower, $forms, self::JSON === $encoding ), $edit );
		} else {
			$cuts = array();
			foreach ( $ranges as $range ) {
				$text = (string) substr( $value, $range[0], $range[1] - $range[0] );
				$map  = null;
				if ( self::JSON === $encoding ) {
					list( $text, $map ) = self::decode( $text, self::JSON );
				}
				$inner = self::edit( $text, self::lower( $text ), self::shape( $text, $forms ), $forms, $depth - 1, $edit );
				if ( null === $map && array() !== $inner ) {
					$new    = self::apply( $text, $inner );
					$cuts[] = array( $range[2], $range[1], strlen( $new ) . ':"' . $new );
				}
				foreach ( null === $map ? array() : $inner as $cut ) {
					$cuts[] = array( $range[0] + self::stored( $map, $cut[0] ), $range[0] + self::stored( $map, $cut[1] ), self::encode( self::JSON, $cut[2], '', $edit ) );
				}
			}
		}
		if ( array() !== $cuts && self::PLAIN !== $encoding && self::parses( $value, $encoding ) && ! self::parses( self::apply( $value, $cuts ), $encoding ) ) {
			$edit['fault'] = '' === $edit['fault'] ? 'rewrite_breaks_value' : $edit['fault'];
		}
		return $cuts;
	}

	/**
	 * The cuts that edit the script at each of its elements in a text.
	 *
	 * @param string  $text     Text as stored.
	 * @param array[] $elements Elements of the text, from {@see found()}.
	 * @param array   $edit     The edit, as for {@see edit()}.
	 * @return array[] Cuts `[from, to, bytes]` in order.
	 */
	private static function cuts( $text, array $elements, array &$edit ) {
		$cuts    = array();
		$cleaned = $edit['cleaned'];
		foreach ( $elements as $element ) {
			if ( '' === $element['identity'] || ( null !== $element['src'] ) !== $edit['source'] || hash( 'sha256', $element['identity'] ) !== $edit['sha'] ) {
				continue;
			}
			++$edit['count'];
			if ( '' === $cleaned ) {
				$cuts[] = array( $element['start'], $element['close'], '' );
				continue;
			}
			$tail = self::lower( $cleaned );
			if ( false !== strpos( $tail, '</script' ) || false !== strpos( $tail, '<\\/script' ) ) {
				$edit['fault'] = 'cleaned_bad_script';
			}
			$bytes  = '' === $element['form'] ? $cleaned : self::encode( $element['form'], $cleaned, (string) substr( $text, $element['start'], 2 ), $edit );
			$cuts[] = array( $element['from'], $element['end'], $bytes );
		}
		return $cuts;
	}

	/**
	 * A text with its cuts made.
	 *
	 * @param string  $text Text.
	 * @param array[] $cuts Cuts in order, as {@see edit()} gives them.
	 * @return string
	 */
	private static function apply( $text, array $cuts ) {
		$out  = '';
		$done = 0;
		foreach ( $cuts as $cut ) {
			$out .= (string) substr( $text, $done, $cut[0] - $done ) . $cut[2];
			$done = $cut[1];
		}
		return $out . (string) substr( $text, $done );
	}

	/**
	 * The strings of a serialized or JSON value that hold a script, or null
	 * when a `<script` lies outside every string and the value reads as a whole.
	 *
	 * @param string   $value    Value.
	 * @param string   $lower    The value in ASCII lower case.
	 * @param string   $encoding SERIALIZED or JSON.
	 * @param string[] $forms    Forms the read decodes.
	 * @return array|null Ranges `[from, to, head)`; head is where the declared length starts.
	 */
	private static function ranges( $value, $lower, $encoding, array $forms ) {
		$hits  = array();
		$marks = self::marks_from( $forms );
		$next  = self::hit( $lower, 0, $marks );
		foreach ( self::JSON === $encoding ? self::json_strings( $value ) : self::serialized_strings( $value ) as $range ) {
			if ( false === $next ) {
				return $hits;
			}
			if ( null === $range || $next < $range[0] ) {
				return null;
			}
			if ( $next < $range[1] ) {
				$hits[] = $range;
				$next   = self::hit( $lower, $range[1], $marks );
			}
		}
		return false === $next ? $hits : null;
	}

	/**
	 * The literal tag and the marks of the forms a read decodes, each with
	 * the offset {@see hit()} found it at last.
	 *
	 * @param string[] $forms Forms.
	 * @return array<string,int|false>
	 */
	private static function marks_from( array $forms ) {
		return array_fill_keys( array_merge( array( '<script' ), self::marks( $forms ) ), -1 );
	}

	/**
	 * Offset of the first mark at or after an offset.
	 *
	 * @param string $lower Text in ASCII lower case.
	 * @param int    $from  Offset.
	 * @param array  $marks From {@see marks_from()}; each search moves its mark on.
	 * @return int|false
	 */
	private static function hit( $lower, $from, array &$marks ) {
		$first = false;
		foreach ( $marks as $mark => $at ) {
			if ( false !== $at && $at < $from ) {
				$at             = strpos( $lower, (string) $mark, $from );
				$marks[ $mark ] = $at;
			}
			if ( false !== $at && ( false === $first || $at < $first ) ) {
				$first = $at;
			}
		}
		return $first;
	}

	/**
	 * The text decoded once in each form the read decodes and the text shows a mark of.
	 *
	 * @param string   $text  Text.
	 * @param string   $lower The text in ASCII lower case.
	 * @param string[] $forms Forms the read decodes.
	 * @return array[] `[decoded text, map, form]`, see {@see decode()}.
	 */
	private static function views( $text, $lower, array $forms ) {
		$views = array();
		foreach ( array( self::ESCAPE, self::ENTITY, self::URL ) as $form ) {
			if ( ! in_array( $form, $forms, true ) ) {
				continue;
			}
			foreach ( self::MARKS[ $form ] as $mark ) {
				if ( false !== strpos( $lower, $mark ) ) {
					$views[] = array_merge( self::decode( $text, $form ), array( $form ) );
					break;
				}
			}
		}
		return $views;
	}

	/**
	 * A text with the tokens of one form decoded.
	 *
	 * @param string $text Text.
	 * @param string $form JSON, ESCAPE, ENTITY or URL.
	 * @return array{0:string,1:string} The decoded text, and its map: per decoded token one
	 *         `V4` record of its decoded offset, stored offset, decoded length and stored length.
	 */
	private static function decode( $text, $form ) {
		$map   = '';
		$shift = 0;
		$out   = preg_replace_callback(
			self::TOKENS[ $form ],
			static function ( $hit ) use ( $form, &$map, &$shift ) {
				$raw = $hit[0][0];
				$new = self::token( $form, $raw );
				if ( $new !== $raw ) {
					$map   .= pack( 'V4', $hit[0][1] - $shift, $hit[0][1], strlen( $new ), strlen( $raw ) );
					$shift += strlen( $raw ) - strlen( $new );
				}
				return $new;
			},
			$text,
			-1,
			$count,
			PREG_OFFSET_CAPTURE
		);
		return null === $out ? array( $text, '' ) : array( $out, $map );
	}

	/**
	 * The bytes one token of a form stands for, or the token when it stands for none.
	 *
	 * @param string $form JSON, ESCAPE, ENTITY or URL.
	 * @param string $raw  Token.
	 * @return string
	 */
	private static function token( $form, $raw ) {
		if ( self::ENTITY === $form ) {
			return html_entity_decode( $raw, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		}
		if ( self::URL === $form ) {
			return chr( (int) hexdec( substr( $raw, 1 ) ) );
		}
		if ( self::ESCAPE === $form && 'u' !== $raw[1] ) {
			$simple = array(
				'n' => "\n",
				'r' => "\r",
				't' => "\t",
			);
			return 'x' === $raw[1] ? chr( (int) hexdec( substr( $raw, 2 ) ) ) : ( $simple[ $raw[1] ] ?? $raw[1] );
		}
		$decoded = json_decode( '"' . $raw . '"' );
		return is_string( $decoded ) ? $decoded : $raw;
	}

	/**
	 * Bytes of a text written in a form, so that the form decodes them back.
	 *
	 * @param string $form JSON, ESCAPE, ENTITY or URL.
	 * @param string $text Text.
	 * @param string $lead The first two bytes of the escape that opened the element: `\x` or `\u`.
	 * @param array  $edit The edit, as for {@see edit()}.
	 * @return string
	 */
	private static function encode( $form, $text, $lead, array &$edit ) {
		if ( '' === $text ) {
			return '';
		}
		if ( self::ENTITY === $form ) {
			return htmlspecialchars( $text, ENT_QUOTES, 'UTF-8' );
		}
		if ( self::URL === $form ) {
			return rawurlencode( $text );
		}
		if ( self::ESCAPE === $form ) {
			$format = '\\x' === strtolower( $lead ) ? '\\x%02x' : '\\u%04x';
			return (string) preg_replace_callback(
				'~[\x00-\x1f"\'<>&\\\\]~',
				static function ( $hit ) use ( $format ) {
					return sprintf( $format, ord( $hit[0] ) );
				},
				$text
			);
		}
		$json = json_encode( $text, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- wp_json_encode() rewrites bytes that are no UTF-8; a field must keep them or fail.
		if ( false === $json ) {
			$edit['fault'] = '' === $edit['fault'] ? 'rewrite_unencodable' : $edit['fault'];
			return $text;
		}
		return (string) substr( $json, 1, -1 );
	}

	/**
	 * Where a decoded offset lies in the stored text.
	 *
	 * @param string $map From {@see decode()}.
	 * @param int    $at  Decoded offset.
	 * @return int
	 */
	private static function stored( $map, $at ) {
		$record = self::record( $map, $at );
		if ( null === $record ) {
			return $at;
		}
		if ( $at === $record[1] ) {
			return $record[2];
		}
		return $record[2] + $record[4] + max( 0, $at - $record[1] - $record[3] );
	}

	/**
	 * Whether a decoded offset starts a decoded token.
	 *
	 * @param string $map From {@see decode()}.
	 * @param int    $at  Decoded offset.
	 * @return bool
	 */
	private static function encoded( $map, $at ) {
		$record = self::record( $map, $at );
		return null !== $record && $at === $record[1];
	}

	/**
	 * The last token of a map that starts at or before a decoded offset.
	 *
	 * @param string $map From {@see decode()}.
	 * @param int    $at  Decoded offset.
	 * @return array<int,int>|null `[1 => decoded offset, stored offset, decoded length, stored length]`.
	 */
	private static function record( $map, $at ) {
		$found = null;
		$low   = 0;
		$high  = intdiv( strlen( $map ), self::MAP_RECORD ) - 1;
		while ( $low <= $high ) {
			$mid    = ( $low + $high ) >> 1;
			$record = unpack( 'V4', $map, $mid * self::MAP_RECORD );
			if ( $record[1] <= $at ) {
				$found = $record;
				$low   = $mid + 1;
			} else {
				$high = $mid - 1;
			}
		}
		return $found;
	}

	/**
	 * Whether a value parses in its encoding.
	 *
	 * @param string $value    Value.
	 * @param string $encoding SERIALIZED or JSON.
	 * @return bool
	 */
	private static function parses( $value, $encoding ) {
		if ( self::JSON === $encoding ) {
			json_decode( $value );
			return JSON_ERROR_NONE === json_last_error();
		}
		$value = trim( $value );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize, WordPress.PHP.NoSilencedErrors.Discouraged -- checks that a stored value still parses; no class is built.
		return 'b:0;' === $value || false !== @unserialize( $value, array( 'allowed_classes' => false ) );
	}

	/**
	 * The `s:<length>:"…";` strings of a serialized value, by their declared lengths.
	 *
	 * @param string $value Serialized value.
	 * @return Generator Yields ranges `[from, to, head)`, then null when a declared length does not fit.
	 */
	private static function serialized_strings( $value ) {
		$size = strlen( $value );
		$pos  = 0;
		for ( $at = strpos( $value, 's:' ); false !== $at; $at = strpos( $value, 's:', $pos ) ) {
			$pos    = $at + 2;
			$digits = strspn( $value, '0123456789', $pos );
			if ( 0 === $digits || $digits > 10 || ':"' !== substr( $value, $pos + $digits, 2 ) ) {
				continue;
			}
			$from = $pos + $digits + 2;
			$to   = $from + (int) substr( $value, $pos, $digits );
			if ( $to + 2 > $size || '";' !== substr( $value, $to, 2 ) ) {
				yield null;
				return;
			}
			yield array( $from, $to, $pos );
			$pos = $to + 2;
		}
	}

	/**
	 * The string literals of a JSON value, escapes kept.
	 *
	 * @param string $value JSON text.
	 * @return Generator Yields ranges `[from, to, from)`, then null when a string does not close.
	 */
	private static function json_strings( $value ) {
		for ( $open = strpos( $value, '"' ); false !== $open; $open = strpos( $value, '"', $close + 1 ) ) {
			$close = $open;
			do {
				$close = strpos( $value, '"', $close + 1 );
				if ( false === $close ) {
					yield null;
					return;
				}
				$slashes = 0;
				for ( $back = $close - 1; $back > $open && '\\' === $value[ $back ]; $back-- ) {
					++$slashes;
				}
			} while ( 1 === $slashes % 2 );
			yield array( $open + 1, $close, $open + 1 );
		}
	}

	/**
	 * Identities of script elements: the trimmed `src` of an external
	 * script, the bytes between the tags of an inline one.
	 *
	 * @param array[] $elements Elements, from {@see found()}.
	 * @return array{scripts:array<string,string>,sources:array<string,string>} Identities by SHA-256.
	 */
	private static function scripts( array $elements ) {
		$found = self::NONE;
		foreach ( $elements as $element ) {
			if ( '' !== $element['identity'] ) {
				$found[ null === $element['src'] ? 'scripts' : 'sources' ][ hash( 'sha256', $element['identity'] ) ] = $element['identity'];
			}
		}
		return $found;
	}

	/**
	 * The script elements of a text as stored and once decoded in each form
	 * it holds a mark of, in stored order. An element that starts inside
	 * another one is code of that one, as a tag a script writes.
	 *
	 * @param string   $text  Text.
	 * @param string   $lower The text in ASCII lower case.
	 * @param string[] $forms Forms the read decodes.
	 * @param bool     $json  Whether `<\/script` ends a literal script too.
	 * @return array[] Elements as {@see elements()} yields them, offsets in the stored text,
	 *                 and `form`: '' for a literal tag, else the form that decoded it.
	 */
	private static function found( $text, $lower, array $forms, $json ) {
		$all = array();
		foreach ( self::elements( $text, $lower, $json, null ) as $element ) {
			$all[] = array( 'form' => '' ) + $element;
		}
		foreach ( self::views( $text, $lower, $forms ) as $view ) {
			foreach ( self::elements( $view[0], self::lower( $view[0] ), false, $view[1] ) as $element ) {
				foreach ( array( 'start', 'from', 'end', 'close' ) as $key ) {
					$element[ $key ] = self::stored( $view[1], $element[ $key ] );
				}
				$all[] = array( 'form' => $view[2] ) + $element;
			}
		}
		usort(
			$all,
			static function ( $a, $b ) {
				return $a['start'] - $b['start'];
			}
		);
		$kept  = array();
		$close = 0;
		foreach ( $all as $element ) {
			if ( $element['start'] >= $close ) {
				$kept[] = $element;
				$close  = $element['close'];
			}
		}
		return $kept;
	}

	/**
	 * The script elements of a text, with the offsets a rewrite needs.
	 *
	 * @param string      $text  Text.
	 * @param string      $lower The text in ASCII lower case.
	 * @param bool        $json  Whether `<\/script` ends a script too.
	 * @param string|null $map   Map of a decoded text, see {@see decode()}: only an element whose
	 *                           `<` a token decoded counts. Null for a text as stored.
	 * @return Generator Yields `{start, from, end, close, src, identity}`: the element runs from
	 *         `start` to `close`, its content from `from` to `end`; `src` is `[from, to)` of the
	 *         address of an external script, else null; `identity` is '' for no script.
	 */
	private static function elements( $text, $lower, $json, $map ) {
		$size = strlen( $text );
		$ends = $json ? array(
			'</script'   => -1,
			'<\\/script' => -1,
		) : array( '</script' => -1 );
		$gt   = -1;
		$at   = 0;
		while ( $at < $size ) {
			$start = strpos( $lower, '<script', $at );
			if ( false === $start ) {
				return;
			}
			$at = $start + 7;
			if ( null !== $map && ! self::encoded( $map, $start ) ) {
				continue;
			}
			if ( $gt < $at ) {
				$gt = strpos( $text, '>', $at );
				if ( false === $gt ) {
					return;
				}
			}
			$tag = self::start_tag( $text, $at );
			if ( null === $tag ) {
				return;
			}
			if ( false === $tag ) {
				continue;
			}
			$from = $tag['end'];
			foreach ( $ends as $marker => $position ) {
				if ( $position < $from ) {
					$position        = strpos( $lower, $marker, $from );
					$ends[ $marker ] = false === $position ? $size : $position;
				}
			}
			$end = min( $ends );
			$at  = $end + 1;
			if ( null !== $tag['src'] ) {
				$identity = trim( $tag['src'], self::SPACE );
			} else {
				$identity = (string) substr( $text, $from, $end - $from );
				$identity = '' === trim( $identity ) ? '' : $identity;
			}
			$close = $end < $size ? strpos( $text, '>', $end ) : false;
			yield array(
				'start'    => $start,
				'from'     => $from,
				'end'      => $end,
				'close'    => false === $close ? $size : $close + 1,
				'src'      => null === $tag['src'] ? null : array( $tag['src_at'], $tag['src_at'] + strlen( $tag['src'] ) ),
				'identity' => $identity,
			);
		}
	}

	/**
	 * Read a start tag by the attribute rules of a browser.
	 *
	 * @param string $text Text.
	 * @param int    $at   Offset after `<script`.
	 * @return array{end:int,src:string|null,src_at:int}|false|null False: no start tag here. Null: the tag never ends.
	 */
	private static function start_tag( $text, $at ) {
		$size = strlen( $text );
		if ( $at >= $size || false === strpos( self::SPACE . '/>', $text[ $at ] ) ) {
			return false;
		}
		$src    = null;
		$src_at = 0;
		$pos    = $at;
		while ( true ) {
			$pos += strspn( $text, self::SPACE . '/', $pos );
			if ( $pos >= $size ) {
				return null;
			}
			if ( '>' === $text[ $pos ] ) {
				return array(
					'end'    => $pos + 1,
					'src'    => $src,
					'src_at' => $src_at,
				);
			}
			$name      = $pos++;
			$pos      += $pos < $size ? strcspn( $text, self::SPACE . '/>=', $pos ) : 0;
			$attribute = self::lower( substr( $text, $name, $pos - $name ) );
			$pos      += $pos < $size ? strspn( $text, self::SPACE, $pos ) : 0;
			$value     = '';
			$value_at  = $pos;
			if ( $pos < $size && '=' === $text[ $pos ] ) {
				++$pos;
				$pos     += $pos < $size ? strspn( $text, self::SPACE, $pos ) : 0;
				$quote    = $pos < $size ? $text[ $pos ] : '';
				$value_at = $pos;
				if ( '"' === $quote || "'" === $quote ) {
					$end = strpos( $text, $quote, $pos + 1 );
					if ( false === $end ) {
						return null;
					}
					$value    = (string) substr( $text, $pos + 1, $end - $pos - 1 );
					$value_at = $pos + 1;
					$pos      = $end + 1;
				} elseif ( $pos < $size ) {
					$length = strcspn( $text, self::SPACE . '>', $pos );
					$value  = (string) substr( $text, $pos, $length );
					$pos   += $length;
				}
			}
			if ( 'src' === $attribute && null === $src ) {
				$src    = $value;
				$src_at = $value_at;
			}
		}
	}

	/**
	 * Decoded bytes of a value that is base64 as a whole.
	 *
	 * @param string $value Field value.
	 * @return string '' when the value is no base64.
	 */
	private static function base64( $value ) {
		$value = trim( $value );
		if ( strlen( $value ) < self::MIN_BASE64_CHARS || ! preg_match( '~^[A-Za-z0-9+/\s]++={0,2}$~', $value ) ) {
			return '';
		}
		$decoded = base64_decode( $value, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- reads a stored value to find a script in it, strict.
		return false === $decoded ? '' : $decoded;
	}

	/**
	 * ASCII lower case, the same in every locale.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function lower( $text ) {
		return strtr( $text, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz' );
	}

	/**
	 * Whether a value is shaped as a JSON object or list.
	 *
	 * @param string $value Field value.
	 * @return bool
	 */
	private static function looks_json( $value ) {
		$value = trim( $value );
		$ends  = substr( $value, 0, 1 ) . substr( $value, -1 );
		return '{}' === $ends || '[]' === $ends;
	}
}
