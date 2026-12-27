<?php
/**
 * Schema registry for custom tables.
 *
 * Stores per-table CREATE SQL, current version, and the column used for
 * `table_prune_older_than`. The installer (Segurium_Storage_Tables) compares
 * registered versions against the stored versions in the segurium_schema_versions
 * option and runs dbDelta when they differ.
 *
 * SQL templates follow dbDelta's parsing rules: single-space column definitions,
 * `PRIMARY KEY  (…)` with two spaces, one column per line.
 *
 * @package Segurium
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Table schema registry.
 */
class Segurium_Storage_Schema_Registry {

	/**
	 * Registered tables.
	 *
	 * Each entry: [ 'sql' => $create_sql_template, 'version' => int,
	 *               'prune_column' => string ].
	 *
	 * The SQL template uses the {prefix} placeholder in place of $wpdb->prefix.
	 * Charset/collation are appended by the installer so table_install_all()
	 * doesn't have to know the target MySQL version.
	 *
	 * @var array<string, array<string, mixed>>
	 */
	private static $tables = array();

	/**
	 * Register a single logical table.
	 *
	 * @param string $logical      Logical name (without the segurium_ prefix).
	 * @param string $sql_template CREATE TABLE SQL with {prefix} placeholder.
	 * @param int    $version      Schema version (monotonically increasing).
	 * @param string $prune_column Column used by table_prune_older_than.
	 */
	public static function register( string $logical, string $sql_template, int $version, string $prune_column = 'created_at' ): void {
		self::$tables[ $logical ] = array(
			'sql'          => $sql_template,
			'version'      => $version,
			'prune_column' => $prune_column,
		);
	}

	/**
	 * Return the registered logical names.
	 *
	 * @return array<string>
	 */
	public static function logical_names(): array {
		return array_keys( self::$tables );
	}

	/**
	 * Return all registered entries.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function all(): array {
		return self::$tables;
	}

	/**
	 * Return one entry or null if unknown.
	 *
	 * @param string $logical Logical name.
	 * @return array<string, mixed>|null
	 */
	public static function get( string $logical ): ?array {
		return self::$tables[ $logical ] ?? null;
	}

	/**
	 * Wipe the registry. Used by tests that need a fresh state.
	 */
	public static function reset(): void {
		self::$tables = array();
	}

	/**
	 * Register every Stage-1 table. Called once by the main façade boot().
	 */
	public static function boot(): void {
		self::register( 'integrity_issues', self::sql_integrity_issues(), 3, 'created_at' );
		self::register( 'scan_history', self::sql_scan_history(), 5, 'started_at' );
		self::register( 'scan_runs', self::sql_scan_runs(), 1, 'started_at' );
		self::register( 'scan_findings', self::sql_scan_findings(), 3, 'created_at' );
		self::register( 'file_state', self::sql_file_state(), 1, 'updated_at' );
		self::register( 'content_findings', self::sql_content_findings(), 1, 'updated_at' );
		self::register( 'activity_log', self::sql_activity_log(), 1, 'created_at' );
		self::register( 'ip_list', self::sql_ip_list(), 2, 'created_at' );
		self::register( 'stats_daily', self::sql_stats_daily(), 1, 'day' );
		self::register( 'runtime_kv', self::sql_runtime_kv(), 1, 'updated_at' );
		self::register( 'async_pending', self::sql_async_pending(), 1, 'created_at' );
		self::register( 'realtime_snapshot', self::sql_realtime_snapshot(), 2, 'updated_at' );
		self::register( 'self_check_history', self::sql_self_check_history(), 1, 'created_at' );
		self::register( 'scheduled_scan_log', self::sql_scheduled_scan_log(), 1, 'created_at' );
		self::register( 'cti_outbox', self::sql_cti_outbox(), 1, 'created_at' );
	}

	/**
	 * SQL for the cti_outbox table: telemetry calls the cloud has not taken
	 * yet, sent again oldest first. `body` holds the JSON request body.
	 */
	private static function sql_cti_outbox(): string {
		return "CREATE TABLE {prefix}segurium_cti_outbox (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			msg_id char(36) NOT NULL,
			endpoint varchar(32) NOT NULL,
			body mediumtext NOT NULL,
			created_at int unsigned NOT NULL,
			attempts smallint unsigned NOT NULL DEFAULT 0,
			last_error varchar(64) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY idx_created (created_at)
		)";
	}

	/**
	 * SQL for the integrity_issues table. MyISAM caps a key at 1000 bytes and
	 * utf8mb4 counts 4 bytes per character, so the unique key takes the first
	 * 150 characters of the slug: (10 + 150 + 64) * 4 = 896 bytes.
	 */
	private static function sql_integrity_issues(): string {
		return "CREATE TABLE {prefix}segurium_integrity_issues (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			comp_type varchar(10) NOT NULL,
			comp_slug varchar(191) NOT NULL,
			comp_version varchar(50) NOT NULL,
			comp_name varchar(191) NOT NULL,
			file_path varchar(500) NOT NULL,
			file_path_hash char(64) NOT NULL,
			verdict varchar(20) NOT NULL,
			status varchar(20) NOT NULL DEFAULT 'open',
			sha256 char(64) NOT NULL DEFAULT '',
			is_malicious tinyint unsigned NOT NULL DEFAULT 0,
			backup_id varchar(191) DEFAULT NULL,
			created_at int unsigned NOT NULL,
			fixed_at int unsigned DEFAULT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY uq_comp_file (comp_type, comp_slug(150), file_path_hash),
			KEY idx_status (status, created_at),
			KEY idx_comp (comp_type, comp_slug),
			KEY idx_created (created_at)
		)";
	}

	/** SQL for the scan_history table. */
	private static function sql_scan_history(): string {
		return 'CREATE TABLE {prefix}segurium_scan_history (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			scan_uuid char(36) NOT NULL,
			scan_type varchar(20) NOT NULL,
			status varchar(20) NOT NULL,
			started_at int unsigned NOT NULL,
			finished_at int unsigned DEFAULT NULL,
			files_found int unsigned NOT NULL DEFAULT 0,
			files_scanned int unsigned NOT NULL DEFAULT 0,
			files_failed int unsigned NOT NULL DEFAULT 0,
			files_skipped int unsigned NOT NULL DEFAULT 0,
			threats_found int unsigned NOT NULL DEFAULT 0,
			threats_cleaned int unsigned NOT NULL DEFAULT 0,
			trigger_source varchar(20) NOT NULL,
			error_code varchar(40) DEFAULT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY uq_scan_uuid (scan_uuid),
			KEY idx_started (started_at),
			KEY idx_status (status, started_at)
		)';
	}

	/**
	 * SQL for the scan_runs table. One row per run. `phases` holds one JSON
	 * object per phase, in run order. Every writer bumps `rev` and names the
	 * value it read in its WHERE clause.
	 */
	private static function sql_scan_runs(): string {
		return "CREATE TABLE {prefix}segurium_scan_runs (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			run_uuid char(36) NOT NULL,
			trigger_source varchar(20) NOT NULL,
			phase_list varchar(191) NOT NULL,
			status varchar(20) NOT NULL,
			error_code varchar(40) DEFAULT NULL,
			current_phase varchar(20) NOT NULL DEFAULT '',
			phases mediumtext NOT NULL,
			announced tinyint unsigned NOT NULL DEFAULT 0,
			rev int unsigned NOT NULL DEFAULT 0,
			started_at int unsigned NOT NULL,
			finished_at int unsigned DEFAULT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY uq_run_uuid (run_uuid),
			KEY idx_started (started_at),
			KEY idx_status (status, started_at)
		)";
	}

	/** SQL for the scan_findings table. */
	private static function sql_scan_findings(): string {
		return 'CREATE TABLE {prefix}segurium_scan_findings (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			scan_uuid char(36) NOT NULL,
			file_path varchar(500) NOT NULL,
			file_path_hash char(64) NOT NULL,
			sha256 char(64) NOT NULL,
			verdict varchar(20) NOT NULL,
			severity tinyint NOT NULL DEFAULT 0,
			status varchar(20) NOT NULL DEFAULT \'open\',
			backup_id varchar(191) DEFAULT NULL,
			sha256_clean char(64) DEFAULT NULL,
			detector varchar(40) NOT NULL,
			created_at int unsigned NOT NULL,
			resolved_at int unsigned DEFAULT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY uq_scan_file (scan_uuid, file_path_hash),
			KEY idx_scan (scan_uuid),
			KEY idx_status (status, created_at),
			KEY idx_sha256 (sha256),
			KEY idx_file_hash (file_path_hash)
		)';
	}

	/**
	 * SQL for the file_state table.
	 *
	 * Canonical current-state projection keyed by file_path_hash. The
	 * scan_findings table is an append-only event log; file_state is the
	 * only source UI reads for "current status per file" and the only
	 * source the cleanup/restore/ignore mutators write to.
	 */
	private static function sql_file_state(): string {
		return "CREATE TABLE {prefix}segurium_file_state (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			file_path varchar(500) NOT NULL,
			file_path_hash char(64) NOT NULL,
			current_status varchar(20) NOT NULL DEFAULT 'open',
			current_sha256 char(64) NOT NULL DEFAULT '',
			verdict varchar(20) NOT NULL DEFAULT '',
			severity tinyint NOT NULL DEFAULT 0,
			detector varchar(40) NOT NULL DEFAULT '',
			last_scan_uuid char(36) DEFAULT NULL,
			backup_id varchar(191) DEFAULT NULL,
			sha256_clean char(64) DEFAULT NULL,
			last_seen_at int unsigned NOT NULL,
			resolved_at int unsigned DEFAULT NULL,
			created_at int unsigned NOT NULL,
			updated_at int unsigned NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY uq_file_hash (file_path_hash),
			KEY idx_status_updated (current_status, updated_at),
			KEY idx_updated (updated_at)
		)";
	}

	/**
	 * SQL for the content_findings table: one row per finding that is no
	 * file, keyed by kind and the hash of the key its kind handler builds.
	 */
	private static function sql_content_findings(): string {
		return "CREATE TABLE {prefix}segurium_content_findings (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			kind varchar(20) NOT NULL,
			locator varchar(500) NOT NULL,
			locator_hash char(64) NOT NULL,
			sha256 char(64) NOT NULL,
			verdict tinyint unsigned NOT NULL DEFAULT 0,
			status varchar(20) NOT NULL DEFAULT 'open',
			backup_id varchar(191) DEFAULT NULL,
			detail mediumtext NOT NULL,
			run_uuid char(36) NOT NULL DEFAULT '',
			created_at int unsigned NOT NULL,
			seen_at int unsigned NOT NULL,
			updated_at int unsigned NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY uq_kind_locator (kind, locator_hash),
			KEY idx_status_updated (status, updated_at),
			KEY idx_updated (updated_at)
		)";
	}

	/** SQL for the activity_log table. */
	private static function sql_activity_log(): string {
		return 'CREATE TABLE {prefix}segurium_activity_log (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			event_type varchar(40) NOT NULL,
			severity tinyint NOT NULL DEFAULT 0,
			actor_ip binary(16) DEFAULT NULL,
			actor_user bigint unsigned DEFAULT NULL,
			subject varchar(191) DEFAULT NULL,
			data_json mediumtext,
			created_at int unsigned NOT NULL,
			PRIMARY KEY  (id),
			KEY idx_type_time (event_type, created_at),
			KEY idx_time (created_at),
			KEY idx_ip_time (actor_ip, created_at)
		)';
	}

	/** SQL for the ip_list table. */
	private static function sql_ip_list(): string {
		return "CREATE TABLE {prefix}segurium_ip_list (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			ip binary(16) NOT NULL,
			cidr_bits tinyint unsigned NOT NULL DEFAULT 128,
			list_type varchar(20) NOT NULL,
			reason varchar(191) DEFAULT NULL,
			source varchar(40) NOT NULL DEFAULT 'manual',
			hits int unsigned NOT NULL DEFAULT 0,
			created_at int unsigned NOT NULL,
			expires_at int unsigned DEFAULT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY uq_ip_cidr_type (ip, cidr_bits, list_type),
			KEY idx_type_exp (list_type, expires_at),
			KEY idx_exp (expires_at)
		)";
	}

	/** SQL for the stats_daily table. */
	private static function sql_stats_daily(): string {
		return 'CREATE TABLE {prefix}segurium_stats_daily (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			day date NOT NULL,
			scope varchar(40) NOT NULL,
			metric_key varchar(191) NOT NULL,
			value bigint unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			UNIQUE KEY uq_day_scope_key (day, scope, metric_key),
			KEY idx_day (day),
			KEY idx_scope_day (scope, day)
		)';
	}

	/** SQL for the runtime_kv table. */
	private static function sql_runtime_kv(): string {
		return 'CREATE TABLE {prefix}segurium_runtime_kv (
			kv_key varchar(191) NOT NULL,
			kv_value mediumblob NOT NULL,
			expires_at int unsigned DEFAULT NULL,
			updated_at int unsigned NOT NULL,
			PRIMARY KEY  (kv_key),
			KEY idx_expires (expires_at)
		)';
	}

	/**
	 * SQL for the async_pending table.
	 *
	 * One row per submitted-but-unverdicted file, replacing
	 * the per-scan `async_scan:pending:{scan_id}` runtime_kv JSON blob. The
	 * blob was rewritten whole on every submit batch and every drained
	 * verdict row (O(n²) on the unknown-file count) and capped at the 16 MB
	 * MEDIUMBLOB limit (~100-160K files), so it could never reach the 1M-file
	 * target. With a dedicated indexed table every submit / fan-out / delete
	 * is an O(log n) B-tree access and PHP never loads the whole set.
	 *
	 * PRIMARY KEY (scan_uuid, file_path_hash) makes submit idempotent (a
	 * re-submitted path is a no-op upsert, never a duplicate) and lets the
	 * drain delete by sha without a row scan. KEY (scan_uuid, sha256) fans a
	 * single content verdict out to every path that shares that hash.
	 */
	private static function sql_async_pending(): string {
		return "CREATE TABLE {prefix}segurium_async_pending (
			scan_uuid char(36) NOT NULL,
			sha256 char(64) NOT NULL,
			file_path varchar(500) NOT NULL,
			file_path_hash char(64) NOT NULL,
			detector varchar(40) NOT NULL DEFAULT 'scanner',
			created_at int unsigned NOT NULL,
			PRIMARY KEY  (scan_uuid, file_path_hash),
			KEY idx_scan_sha (scan_uuid, sha256)
		)";
	}

	/**
	 * SQL for the realtime_snapshot table.
	 *
	 * The realtime FIM baseline is one row per file, keyed by
	 * file_path_hash, instead of a single `realtime:snapshot` runtime_kv JSON
	 * blob. `generation` is a per-reconcile run marker: each cron tick stamps
	 * every surviving file with the current generation, then mark-and-sweeps
	 * rows of any other generation (the deleted files). No whole-set load, no
	 * MEDIUMBLOB / max_allowed_packet ceiling.
	 */
	private static function sql_realtime_snapshot(): string {
		return 'CREATE TABLE {prefix}segurium_realtime_snapshot (
			file_path_hash char(64) NOT NULL,
			file_path varchar(500) NOT NULL,
			mtime int unsigned NOT NULL,
			size bigint unsigned NOT NULL DEFAULT 0,
			generation int unsigned NOT NULL,
			updated_at int unsigned NOT NULL,
			seen_mtime int unsigned NOT NULL DEFAULT 0,
			churn tinyint unsigned NOT NULL DEFAULT 0,
			next_check_at int unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (file_path_hash),
			KEY idx_generation (generation)
		)';
	}

	/** SQL for the self_check_history table. */
	private static function sql_self_check_history(): string {
		return 'CREATE TABLE {prefix}segurium_self_check_history (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			check_type varchar(40) NOT NULL,
			status varchar(20) NOT NULL,
			result_json mediumtext,
			created_at int unsigned NOT NULL,
			PRIMARY KEY  (id),
			KEY idx_type_time (check_type, created_at),
			KEY idx_time (created_at)
		)';
	}

	/** SQL for the scheduled_scan_log table. */
	private static function sql_scheduled_scan_log(): string {
		return 'CREATE TABLE {prefix}segurium_scheduled_scan_log (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			scan_uuid char(36) DEFAULT NULL,
			level varchar(10) NOT NULL,
			message text NOT NULL,
			created_at int unsigned NOT NULL,
			PRIMARY KEY  (id),
			KEY idx_time (created_at),
			KEY idx_scan (scan_uuid)
		)';
	}
}
