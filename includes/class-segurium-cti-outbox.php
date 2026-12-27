<?php
/**
 * Delivery of telemetry to the Segurium cloud.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Telemetry calls the cloud did not take, resent by cron oldest first.
 */
final class Segurium_CTI_Outbox {

	const CRON_HOOK      = 'segurium_cti_outbox_drain';
	const TRANSIENT_LOCK = 'segurium_cti_outbox_lock';
	const OPTION_DROPPED = 'segurium_cti_outbox_dropped';

	const DROPPED_MESSAGE = 'telemetry_dropped';

	const MAX_ROWS       = 500;
	const MAX_AGE_SEC    = 7 * DAY_IN_SECONDS;
	const BATCH          = 50;
	const BUDGET_SEC     = 60;
	const LOCK_SEC       = 5 * MINUTE_IN_SECONDS;
	const RETRY_BASE_SEC = MINUTE_IN_SECONDS;
	const RETRY_MAX_SEC  = 6 * HOUR_IN_SECONDS;
	const REPORT_DELAY   = HOUR_IN_SECONDS;

	const ENDPOINTS = array(
		'messages'             => array( Segurium_CTI_Client::MESSAGES_ENDPOINT, 10 ),
		'platform'             => array( Segurium_CTI_Client::PLATFORM_ENDPOINT, 5 ),
		'components'           => array( Segurium_CTI_Client::COMPONENTS_ENDPOINT, 5 ),
		'log_action'           => array( Segurium_CTI_Client::LOG_ACTION_ENDPOINT, 5 ),
		'log_component_action' => array( Segurium_CTI_Client::LOG_COMPONENT_ACTION_ENDPOINT, 5 ),
	);

	const DROP_REASONS = array( 'full', 'expired', 'rejected', 'unstored' );

	/**
	 * A 401 or 403 repeats until the site registers again, so retrying one
	 * would hold every later call behind it.
	 */
	const RETRY_STATUSES = array( 408, 409, 425, 429 );

	const SENT     = 'sent';
	const RETRY    = 'retry';
	const REJECTED = 'rejected';

	/**
	 * Send one call, or keep it for a later attempt.
	 *
	 * @param string $endpoint Key of ENDPOINTS.
	 * @param array  $body     Request body.
	 * @return bool False when the outbox refused the call: no consent, outbox
	 *              full, or the row could not be stored. A call the cloud
	 *              rejected is settled, since a resend would get the same answer.
	 */
	public static function send( string $endpoint, array $body ): bool {
		if ( ! isset( self::ENDPOINTS[ $endpoint ] ) || ! self::consented() ) {
			return false;
		}

		$row = array(
			'msg_id'     => wp_generate_uuid4(),
			'endpoint'   => $endpoint,
			'body'       => (string) wp_json_encode( $body ),
			'created_at' => time(),
			'attempts'   => 0,
			'last_error' => '',
		);

		if ( self::pending() > 0 ) {
			return self::enqueue( $row );
		}

		list( $outcome, $error ) = self::attempt( $row );
		if ( self::SENT === $outcome ) {
			return true;
		}
		if ( self::REJECTED === $outcome ) {
			self::count_drop( 'rejected', $endpoint . ' ' . $error );
			self::schedule( time() + self::REPORT_DELAY );
			return true;
		}

		$row['attempts']   = 1;
		$row['last_error'] = $error;
		return self::enqueue( $row );
	}

	/**
	 * Cron: send the waiting calls oldest first, then report what was dropped.
	 *
	 * @return void
	 */
	public static function drain(): void {
		if ( ! self::consented() ) {
			self::purge();
			return;
		}
		if ( get_transient( self::TRANSIENT_LOCK ) ) {
			return;
		}
		set_transient( self::TRANSIENT_LOCK, 1, self::LOCK_SEC );

		try {
			self::drain_locked();
		} catch ( Throwable $e ) {
			Segurium_Debug::log( '[segurium] cti_outbox_drain_failed: ' . $e->getMessage() );
			self::schedule( time() + self::RETRY_BASE_SEC );
		} finally {
			delete_transient( self::TRANSIENT_LOCK );
		}
	}

	/**
	 * Calls waiting in the outbox.
	 *
	 * @return int
	 */
	public static function pending(): int {
		return (int) Segurium_Storage::table_get_var( 'cti_outbox', 'SELECT COUNT(*) FROM {{table}}' );
	}

	/**
	 * Drop every waiting call and the drop count.
	 *
	 * @return void
	 */
	public static function purge(): void {
		Segurium_Storage::table_prune_older_than( 'cti_outbox', PHP_INT_MAX, 'created_at' );
		Segurium_Storage::setting_delete( self::OPTION_DROPPED );
		wp_clear_scheduled_hook( self::CRON_HOOK );
	}

	/**
	 * Send the waiting calls on the next cron run.
	 *
	 * @return void
	 */
	public static function kick(): void {
		if ( self::pending() > 0 ) {
			self::schedule( time() );
		}
	}

	/**
	 * Stop the drain. The waiting calls stay for the next activation.
	 *
	 * @return void
	 */
	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::CRON_HOOK );
		delete_transient( self::TRANSIENT_LOCK );
	}

	/**
	 * Drain body, run under the lock.
	 *
	 * @return void
	 */
	private static function drain_locked(): void {
		$expired = Segurium_Storage::table_prune_older_than( 'cti_outbox', time() - self::MAX_AGE_SEC, 'created_at' );
		if ( $expired > 0 ) {
			self::count_drop( 'expired', $expired . ' calls', $expired );
		}

		$started = microtime( true );
		$rows    = Segurium_Storage::table_get_results(
			'cti_outbox',
			'SELECT id, msg_id, endpoint, body, created_at, attempts FROM {{table}} WHERE id > %d ORDER BY id ASC LIMIT %d',
			array( 0, self::BATCH ),
			ARRAY_A
		);

		foreach ( $rows as $row ) {
			list( $outcome, $error ) = self::attempt( $row );

			if ( self::RETRY === $outcome ) {
				$attempts = (int) $row['attempts'] + 1;
				Segurium_Storage::table_update(
					'cti_outbox',
					array(
						'attempts'   => $attempts,
						'last_error' => $error,
					),
					array( 'id' => (int) $row['id'] )
				);
				self::schedule( time() + self::retry_delay( $attempts ) );
				return;
			}

			Segurium_Storage::table_delete( 'cti_outbox', array( 'id' => (int) $row['id'] ) );
			if ( self::REJECTED === $outcome ) {
				self::count_drop( 'rejected', $row['endpoint'] . ' ' . $error );
			}
			if ( microtime( true ) - $started > self::BUDGET_SEC ) {
				break;
			}
		}

		if ( ! self::report_drops() ) {
			return;
		}

		if ( self::pending() > 0 ) {
			self::schedule( time() );
		} elseif ( ! Segurium_Storage::setting_get_array( self::OPTION_DROPPED ) ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}
	}

	/**
	 * Send the drop count. A report the cloud refuses is not counted again,
	 * or a refusing cloud would get a new report every hour.
	 *
	 * @return bool False when the report waits in the outbox for a later attempt.
	 */
	private static function report_drops(): bool {
		$dropped = Segurium_Storage::setting_get_array( self::OPTION_DROPPED );
		if ( ! $dropped ) {
			return true;
		}
		Segurium_Storage::setting_delete( self::OPTION_DROPPED );

		$payload = array();
		foreach ( self::DROP_REASONS as $reason ) {
			$payload[ $reason ] = (int) ( $dropped[ $reason ] ?? 0 );
		}
		$payload['pending'] = self::pending();
		$payload['since']   = (int) ( $dropped['since'] ?? 0 );

		$row = array(
			'msg_id'     => wp_generate_uuid4(),
			'endpoint'   => 'messages',
			'body'       => (string) wp_json_encode(
				( new Segurium_CTI_Client() )->message_envelope( self::DROPPED_MESSAGE, (string) wp_json_encode( $payload ) )
			),
			'created_at' => time(),
			'attempts'   => 0,
			'last_error' => '',
		);

		list( $outcome, $error ) = self::attempt( $row );
		if ( self::RETRY !== $outcome ) {
			return true;
		}
		$row['attempts']   = 1;
		$row['last_error'] = $error;
		self::enqueue( $row );
		return false;
	}

	/**
	 * One attempt at one call.
	 *
	 * @param array $row Outbox row.
	 * @return array{0:string,1:string} Outcome and error code.
	 */
	private static function attempt( array $row ): array {
		list( $url, $timeout ) = self::ENDPOINTS[ $row['endpoint'] ];

		$body     = json_decode( (string) $row['body'], true );
		$response = ( new Segurium_CTI_Client() )->post_telemetry(
			$url,
			is_array( $body ) ? $body : array(),
			$timeout,
			array(
				'X-Segurium-Msg-Id'  => (string) $row['msg_id'],
				'X-Segurium-Msg-Age' => (string) max( 0, time() - (int) $row['created_at'] ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return array( self::RETRY, self::error_code( $response ) );
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code >= 200 && $code < 300 ) {
			return array( self::SENT, '' );
		}
		if ( $code >= 400 && $code < 500 && ! in_array( $code, self::RETRY_STATUSES, true ) ) {
			return array( self::REJECTED, 'http_' . $code );
		}
		return array( self::RETRY, 'http_' . $code );
	}

	/**
	 * Store a call for a later attempt.
	 *
	 * @param array $row Outbox row without id.
	 * @return bool False when the call could not be stored.
	 */
	private static function enqueue( array $row ): bool {
		if ( self::pending() >= self::MAX_ROWS ) {
			self::count_drop( 'full', $row['endpoint'] );
			return false;
		}

		try {
			Segurium_Storage::table_insert( 'cti_outbox', $row );
		} catch ( Throwable $e ) {
			self::count_drop( 'unstored', $row['endpoint'] . ' ' . $e->getMessage() );
			return false;
		}

		$head_attempts = (int) Segurium_Storage::table_get_var( 'cti_outbox', 'SELECT attempts FROM {{table}} ORDER BY id ASC LIMIT 1' );
		self::schedule( time() + self::retry_delay( max( 1, $head_attempts ) ) );
		return true;
	}

	/**
	 * Count dropped calls until the next report.
	 *
	 * @param string $reason One of DROP_REASONS.
	 * @param string $detail What was dropped, for the debug log.
	 * @param int    $count  Calls dropped.
	 * @return void
	 */
	private static function count_drop( string $reason, string $detail, int $count = 1 ): void {
		Segurium_Debug::log( '[segurium] cti_outbox_dropped_' . $reason . ': ' . $detail );

		$dropped = Segurium_Storage::setting_get_array( self::OPTION_DROPPED );
		if ( empty( $dropped['since'] ) ) {
			$dropped['since'] = time();
		}
		$dropped[ $reason ] = (int) ( $dropped[ $reason ] ?? 0 ) + $count;
		Segurium_Storage::setting_set( self::OPTION_DROPPED, $dropped );
	}

	/**
	 * Run the drain at $at, or keep an earlier run.
	 *
	 * @param int $at Unix time.
	 * @return void
	 */
	private static function schedule( int $at ): void {
		$next = wp_next_scheduled( self::CRON_HOOK );
		if ( false !== $next && $next <= $at ) {
			return;
		}
		if ( false !== $next ) {
			wp_unschedule_event( $next, self::CRON_HOOK );
		}
		wp_schedule_single_event( $at, self::CRON_HOOK );
	}

	/**
	 * Wait before the next attempt at a call that failed $attempts times.
	 *
	 * @param int $attempts Failed attempts so far, at least 1.
	 * @return int Seconds.
	 */
	private static function retry_delay( int $attempts ): int {
		return (int) min( self::RETRY_MAX_SEC, self::RETRY_BASE_SEC * ( 2 ** min( 16, $attempts - 1 ) ) );
	}

	/**
	 * Short code of a transport error.
	 *
	 * @param WP_Error $error Error.
	 * @return string
	 */
	private static function error_code( WP_Error $error ): string {
		if ( preg_match( '/^cURL error (\d+):/', (string) $error->get_error_message(), $match ) ) {
			return 'curl_' . $match[1];
		}
		$code = (string) $error->get_error_code();
		return 'http_request_failed' === $code ? 'transport' : substr( sanitize_key( $code ), 0, 64 );
	}

	/**
	 * Whether the site owner accepted the External Services disclosure.
	 *
	 * @return bool
	 */
	private static function consented(): bool {
		return Segurium_Storage::setting_get_bool( 'segurium_cti_consent' );
	}
}
