<?php
/**
 * Baseline of the must-use plugins folder for the integrity scan.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Compares each walk of the must-use folder with a baseline stored on the site: these files have no upstream copy.
 */
class Segurium_Integrity_Mu_Baseline {

	const KV_KEY         = 'integrity:mu_baseline';
	const COMPONENT_TYPE = 'mu-plugin';
	const COMPONENT_SLUG = 'mu-plugins';
	const MAX_FILES      = 20000;
	const LOOKUP_CHUNK   = 500;
	const CHANGES_SHOWN  = 500;

	const ERROR_TOO_LARGE   = 'mu_baseline_too_large';
	const ERROR_UNREADABLE  = 'mu_folder_unreadable';
	const ERROR_MISSING     = 'mu_baseline_missing';
	const ERROR_SAVE_FAILED = 'mu_baseline_save_failed';
	const ERROR_READ_FAILED = 'mu_baseline_read_failed';
	const ERROR_OUTDATED    = 'mu_changes_outdated';
	const ERROR_CHANGED     = 'mu_file_changed';

	/**
	 * Most files a baseline holds.
	 *
	 * @return int
	 */
	public static function max_files() {
		return max( 1, (int) apply_filters( 'segurium_integrity_mu_baseline_max_files', self::MAX_FILES ) );
	}

	/**
	 * Read the stored result.
	 *
	 * @return array|null Keys baseline (map or null), pending, files, scanned_at, error; null before the first scan.
	 * @throws Segurium_Storage_Exception When the row cannot be read: a failed read must not pass for a first scan.
	 */
	public static function load() {
		global $wpdb;
		$json = Segurium_Storage::table_get_var(
			'runtime_kv',
			'SELECT kv_value FROM {{table}} WHERE kv_key = %s',
			array( self::KV_KEY )
		);
		if ( null === $json && '' !== $wpdb->last_error ) {
			throw new Segurium_Storage_Exception( 'the must-use baseline cannot be read: ' . esc_html( $wpdb->last_error ) );
		}
		if ( null === $json || '' === $json ) {
			return null;
		}
		$row = json_decode( (string) $json, true );
		if ( ! is_array( $row ) ) {
			Segurium_Debug::log( '[segurium] mu_baseline_corrupt: the stored must-use baseline is not valid JSON, the next scan starts a new one' );
			return null;
		}
		return array(
			'baseline'   => isset( $row['baseline'] ) && is_array( $row['baseline'] ) ? $row['baseline'] : null,
			'pending'    => isset( $row['pending'] ) && is_array( $row['pending'] ) ? array_values( $row['pending'] ) : array(),
			'files'      => (int) ( $row['files'] ?? 0 ),
			'scanned_at' => (int) ( $row['scanned_at'] ?? 0 ),
			'error'      => (string) ( $row['error'] ?? '' ),
		);
	}

	/**
	 * The stored result as the Integrity tab shows it: counts of all pending
	 * changes and the first CHANGES_SHOWN of them, flagged files first.
	 *
	 * @return array|null Null for a site with no must-use file and nothing to report.
	 */
	public static function summary() {
		try {
			$row = self::load();
		} catch ( Segurium_Storage_Exception $e ) {
			Segurium_Debug::log( '[segurium] mu_baseline_read_failed: ' . $e->getMessage() );
			$row = array(
				'pending'    => array(),
				'files'      => 0,
				'scanned_at' => 0,
				'error'      => self::ERROR_READ_FAILED,
			);
		}
		if ( null === $row || ( 0 === $row['files'] && empty( $row['pending'] ) && '' === $row['error'] ) ) {
			return null;
		}

		$pending = '' === $row['error'] ? self::flagged_first( $row['pending'] ) : array();
		$changes = array();
		$counts  = array(
			'new'       => 0,
			'changed'   => 0,
			'malicious' => 0,
		);
		foreach ( $pending as $index => $change ) {
			$kind = 'changed' === ( $change['kind'] ?? '' ) ? 'changed' : 'new';
			++$counts[ $kind ];
			$counts['malicious'] += empty( $change['malicious'] ) ? 0 : 1;
			if ( $index < self::CHANGES_SHOWN ) {
				$changes[] = array(
					'path'      => (string) ( $change['path'] ?? '' ),
					'kind'      => $kind,
					'malicious' => ! empty( $change['malicious'] ),
				);
			}
		}

		return array(
			'files'         => $row['files'],
			'scanned_at'    => $row['scanned_at'],
			'changes'       => $changes,
			'total'         => count( $pending ),
			'new'           => $counts['new'],
			'changed'       => $counts['changed'],
			'malicious'     => $counts['malicious'],
			'error'         => $row['error'],
			'error_message' => self::error_message( $row['error'] ),
		);
	}

	/**
	 * The pending change of a path, as the scan recorded it.
	 *
	 * @param string $path Path as the tab lists it.
	 * @return array|null Null when the path has no pending change or the row cannot be read.
	 */
	public static function pending_change( $path ) {
		try {
			$row = self::load();
		} catch ( Segurium_Storage_Exception $e ) {
			Segurium_Debug::log( '[segurium] mu_baseline_read_failed: ' . $e->getMessage() );
			return null;
		}
		foreach ( null === $row ? array() : $row['pending'] as $change ) {
			if ( (string) ( $change['path'] ?? '' ) === (string) $path ) {
				return $change;
			}
		}
		return null;
	}

	/**
	 * Pending changes in the order the tab lists them: flagged files first, so the cut at CHANGES_SHOWN never hides one.
	 *
	 * @param array $pending Pending changes.
	 * @return array
	 */
	private static function flagged_first( array $pending ) {
		$flagged = array();
		$clean   = array();
		foreach ( $pending as $change ) {
			if ( empty( $change['malicious'] ) ) {
				$clean[] = $change;
			} else {
				$flagged[] = $change;
			}
		}
		return array_merge( $flagged, $clean );
	}

	/**
	 * Text for an error code.
	 *
	 * @param string $code Error code, or ''.
	 * @return string
	 */
	public static function error_message( $code ) {
		switch ( $code ) {
			case '':
				return '';
			case self::ERROR_TOO_LARGE:
				return __( 'Too many files to track.', 'segurium' );
			case self::ERROR_UNREADABLE:
				return __( 'Cannot read the folder.', 'segurium' );
			case self::ERROR_OUTDATED:
				return __( 'This version of the admin page is stale. Reload the page to continue.', 'segurium' );
			case self::ERROR_CHANGED:
				return __( 'File contents changed since the scan.', 'segurium' );
		}
		return __( 'Unexpected error.', 'segurium' );
	}

	/**
	 * Store the result of one walk of the folder.
	 *
	 * @param array|null $files List of path/sha256 pairs; null when the folder cannot be read.
	 * @return void
	 */
	public static function record_scan( $files ) {
		try {
			$stored = self::load();
			$row    = null === $stored
				? array(
					'baseline' => null,
					'pending'  => array(),
					'files'    => 0,
				)
				: $stored;

			$row['scanned_at'] = time();
			$row['error']      = '';
			if ( ! is_array( $files ) ) {
				$row['error'] = self::ERROR_UNREADABLE;
				Segurium_Debug::log( '[segurium] mu_folder_unreadable: the must-use folder cannot be read, baseline left untouched' );
			} elseif ( count( $files ) > self::max_files() ) {
				$row['files'] = count( $files );
				$row['error'] = self::ERROR_TOO_LARGE;
				Segurium_Debug::log(
					sprintf( '[segurium] mu_baseline_too_large: over %d files in the must-use folder, baseline left untouched', self::max_files() )
				);
			} else {
				$row          = array_merge( $row, self::compare( $files, $row['baseline'] ) );
				$row['files'] = count( $files );
			}
		} catch ( Segurium_Storage_Exception $e ) {
			Segurium_Debug::log( '[segurium] mu_baseline_read_failed: ' . $e->getMessage() . ', stored result left untouched' );
			return;
		}

		try {
			self::write( $row );
			return;
		} catch ( Throwable $e ) {
			Segurium_Debug::log( '[segurium] mu_baseline_save_failed: ' . $e->getMessage() );
		}

		// The stored map fitted before, so the row that names the failure keeps the map.
		$row['baseline'] = $stored['baseline'] ?? null;
		$row['pending']  = $stored['pending'] ?? array();
		$row['error']    = self::ERROR_SAVE_FAILED;
		try {
			self::write( $row );
		} catch ( Throwable $e ) {
			Segurium_Debug::log( '[segurium] mu_baseline_save_failed: the error row was not stored either: ' . $e->getMessage() );
		}
	}

	/**
	 * Store the hashes the scan recorded as baseline, without reading the disk. Takes the changes the tab
	 * listed, the first CHANGES_SHOWN; a flagged file and every change past the cut stay pending.
	 *
	 * @param int|null $scanned_at Scan time of the result the owner saw; null to skip the check.
	 * @return int|WP_Error Number of accepted files, or the reason as error code.
	 */
	public static function accept( $scanned_at = null ) {
		try {
			$row     = self::load();
			$flagged = self::malicious_hashes( null === $row ? array() : array_column( $row['pending'], 'hash' ) );
		} catch ( Segurium_Storage_Exception $e ) {
			Segurium_Debug::log( '[segurium] mu_baseline_read_failed: ' . $e->getMessage() . ', nothing accepted' );
			return new WP_Error( self::ERROR_READ_FAILED );
		}
		if ( null === $row ) {
			return new WP_Error( self::ERROR_MISSING );
		}
		if ( '' !== $row['error'] ) {
			return new WP_Error( $row['error'] );
		}
		if ( ! is_array( $row['baseline'] ) ) {
			return new WP_Error( self::ERROR_MISSING );
		}
		if ( null !== $scanned_at && (int) $scanned_at !== $row['scanned_at'] ) {
			return new WP_Error( self::ERROR_OUTDATED );
		}

		$left     = array();
		$accepted = 0;
		foreach ( self::flagged_first( $row['pending'] ) as $index => $change ) {
			$hash = (string) ( $change['hash'] ?? '' );
			if ( ! empty( $change['malicious'] ) || isset( $flagged[ $hash ] ) ) {
				$change['malicious'] = true;
			}
			if ( $index >= self::CHANGES_SHOWN || ! empty( $change['malicious'] ) ) {
				$left[] = $change;
				continue;
			}
			$row['baseline'][ (string) ( $change['path'] ?? '' ) ] = $hash;
			++$accepted;
		}
		$row['pending'] = $left;

		try {
			self::write( $row );
		} catch ( Throwable $e ) {
			Segurium_Debug::log( '[segurium] mu_baseline_save_failed: accept was not stored: ' . $e->getMessage() );
			return new WP_Error( self::ERROR_SAVE_FAILED );
		}
		return $accepted;
	}

	/**
	 * Compare a walk with the baseline.
	 *
	 * @param array      $files    List of path/sha256 pairs.
	 * @param array|null $baseline Map of path to hash, or null for none.
	 * @return array{baseline:array,pending:array}
	 * @throws Segurium_Storage_Exception When the malware findings cannot be read.
	 */
	private static function compare( array $files, $baseline ) {
		$flagged = self::malicious_hashes( array_column( $files, 'sha256' ) );
		$first   = ! is_array( $baseline );
		$kept    = array();
		$pending = array();

		foreach ( $files as $file ) {
			$path      = self::path_key( (string) $file['path'] );
			$hash      = (string) $file['sha256'];
			$malicious = isset( $flagged[ $hash ] );
			$known     = ( $first || ! isset( $baseline[ $path ] ) ) ? null : (string) $baseline[ $path ];

			if ( ! $malicious && ( $first || $known === $hash ) ) {
				$kept[ $path ] = $hash;
				continue;
			}

			$changed = null !== $known && $known !== $hash;
			if ( $changed ) {
				$kept[ $path ] = $known;
			}
			$pending[] = array(
				'path'      => $path,
				'kind'      => $changed ? 'changed' : 'new',
				'hash'      => $hash,
				'malicious' => $malicious,
			);
		}

		return array(
			'baseline' => $kept,
			'pending'  => $pending,
		);
	}

	/**
	 * A path as the row stores it. JSON holds valid UTF-8 only, so any other
	 * name is percent-encoded behind a slash, which no walked path starts with.
	 *
	 * @param string $path Path relative to the must-use folder.
	 * @return string
	 */
	private static function path_key( $path ) {
		return 1 === preg_match( '//u', $path ) ? $path : '/' . rawurlencode( $path );
	}

	/**
	 * Which of the hashes have a malware finding now. Only an ignore by hand clears one, no scan exclusion.
	 * Reads file_state: scan_findings keeps every row open for good.
	 *
	 * @param array $hashes SHA-256 digests.
	 * @return array<string,bool> Flagged digests as keys.
	 * @throws Segurium_Storage_Exception When the findings cannot be read: a failed read must not pass for a clean answer.
	 */
	private static function malicious_hashes( array $hashes ) {
		global $wpdb;
		$flagged = array();
		$lists   = new Segurium_Ignore_Lists( Segurium_Storage_Fs::data_dir() );
		if ( ! $lists->load() && ! $lists->is_absent() ) {
			throw new Segurium_Storage_Exception( 'ignore_lists_unreadable' );
		}
		foreach ( array_chunk( array_values( array_unique( $hashes ) ), self::LOOKUP_CHUNK ) as $chunk ) {
			$found = Segurium_Storage::table_get_results(
				'file_state',
				'SELECT file_path, current_sha256, current_status FROM {{table}} WHERE current_status IN (%s, %s) AND verdict IN (1, 2) AND current_sha256 IN (' . implode( ',', array_fill( 0, count( $chunk ), '%s' ) ) . ')',
				array_merge( array( 'open', 'ignored' ), $chunk ),
				ARRAY_A
			);
			if ( '' !== $wpdb->last_error ) {
				throw new Segurium_Storage_Exception( 'the malware findings cannot be read: ' . esc_html( $wpdb->last_error ) );
			}
			foreach ( $found as $row ) {
				$by_hand = $lists->is_path_ignored( $row['file_path'] ) || $lists->is_hash_ignored( $row['file_path'], $row['current_sha256'] );
				if ( 'open' === $row['current_status'] || ! $by_hand ) {
					$flagged[ strtolower( (string) $row['current_sha256'] ) ] = true;
				}
			}
		}
		return $flagged;
	}

	/**
	 * Persist the row.
	 *
	 * @param array $row Result row.
	 * @return void
	 * @throws Segurium_Storage_Exception When the row cannot be encoded or stored.
	 */
	private static function write( array $row ) {
		$json = wp_json_encode( $row );
		if ( false === $json ) {
			throw new Segurium_Storage_Exception( 'the must-use baseline cannot be encoded' );
		}
		Segurium_Storage::table_upsert(
			'runtime_kv',
			array(
				'kv_key'     => self::KV_KEY,
				'kv_value'   => $json,
				'expires_at' => null,
				'updated_at' => time(),
			),
			array( 'kv_key' )
		);
	}
}
