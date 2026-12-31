<?php
/**
 * Core, plugin, and theme file-hash collection for integrity checks.
 *
 * @package Segurium
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Walks WordPress directories and collects SHA-256 hashes per file.
 */
class Segurium_Integrity {

	const CONTENT_GUARD_PATTERN = '/^wp-content\/(?!plugins\/|themes\/)/';

	/**
	 * WordPress installation root path.
	 *
	 * @var string
	 */
	private $base_path;

	/**
	 * Must-use plugins folder.
	 *
	 * @var string
	 */
	private $mu_dir;

	/**
	 * Compiled user exclusion regex patterns.
	 *
	 * @var array
	 */
	private $exclude_patterns = array();

	/**
	 * Cached result of the case-folding probe on the install root.
	 *
	 * @var bool|null
	 */
	private static $folds_case = null;

	/**
	 * Lowercased copies of the two name lists, built on first use.
	 *
	 * @var array|null
	 */
	private static $folded_lists = null;

	/**
	 * Files and paths excluded from integrity checks by default.
	 *
	 * @var array
	 */
	private static $builtin_excludes = array(
		'wp-config.php',
		'wp-config-sample.php',
		'wp-config-ddev.php',
		'.htaccess',
		'.htpasswd',
		'.user.ini',
		'php.ini',
		'web.config',
		'.ftpquota',
		'wp-includes/version.php',
		'.DS_Store',
		'Thumbs.db',
		'error_log',
		'robots.txt',
		'llms.txt',
		'sitemap.xml',
		'sitemap.xml.gz',
		'favicon.ico',
		'healthcheck.html',
		'health-check.html',
		'cgi-bin',
		'.well-known',
		'404.php',
		'403.shtml',
		'500.shtml',
	);

	/**
	 * Exact root-level names left over from localized WordPress core
	 * packages, which shipped a translated readme/license pair next to
	 * the English one until 5.0. Core updates never remove unknown root
	 * files, so pre-5.0 installs in these locales still carry them.
	 * Matched against the full relative path, so the same names nested
	 * inside a component stay visible.
	 *
	 * @var array
	 */
	private static $builtin_root_excludes = array(
		'liesmich.html',
		'licenc.txt',
		'olvasdel.html',
		'licenca.txt',
		'procitajme.html',
		'licencia.txt',
		'licenza.html',
		'lisenssi.html',
		'licens.html',
		'licens-sv_SE.txt',
		'trwydded.txt',
	);

	/**
	 * File extensions excluded from integrity checks by default.
	 *
	 * @var array
	 */
	private static $builtin_exclude_extensions = array(
		'log',
	);

	/**
	 * Regex patterns for protected files: skipped by the hash-collection
	 * walker and refused as Fix All delete candidates.
	 *
	 * @var array
	 */
	private static $builtin_exclude_patterns = array(
		'/^google[0-9a-f]{16}\.html$/',
		'/^pinterest-[0-9a-z]{5}\.html$/',
		'/^BingSiteAuth\.xml$/i',
		'/^yandex_[0-9a-f]+\.html$/',
		'/^\.well-known\//',
		'/^cgi-bin\//',
		// Favicon / touch-icon variants at the WP root only — narrowed
		// from the spec's bare-extension regex so we don't exclude images
		// shipped inside wp-admin / wp-includes assets.
		'/^[^\/]+\.(ico|png|jpg|jpeg|gif|svg|webp)$/i',
		// Guard against touching wp-content via the core component, but leave
		// plugin/theme files (scanned as their own components) to normal rules.
		self::CONTENT_GUARD_PATTERN,
		// Third-party root loaders and vendor artifacts
		// (auto_prepend_file targets fatal the site when deleted).
		// Root-anchored on purpose: the same basenames nested inside a
		// component stay visible. Trade-offs are documented in
		// docs/features/integrity-scan.md.
		'/^aios-bootstrap\.php$/i',
		'/^wordfence-waf\.php$/i',
		'/^malcare-waf\.php$/i',
		'/^bv_connector_[^\/]*\.php$/i',
		'/^jetbackup\.restore\.[^\/]+\.php$/i',
		'/^backuply-restore\.php$/i',
		'/^installer\.php$/i',
		'/^dup-installer\//i',
		'/^[^\/]+\.conf$/i',
		// Backups of .htaccess, written by hosts and by other plugins.
		// The original is already excluded by name; the suffix spellings
		// vary per host, so match the family by prefix. The lookahead
		// keeps executable suffixes visible — a backup is inert, and
		// .htaccess.php is a dropper an include() can still reach.
		'/(^|\/)\.htaccess(?![^\/]*\.(?:php\d?|phtml|phps|phar|shtml)$)[^\/]+$/i',
		// All-in-One WP Migration writes these at runtime to stop
		// directory listing over its backup store, so they are absent
		// from the wp.org manifest. Pinned to the storage directory
		// itself: the backup subdirectories below it are web-exposed and
		// plugin-writable, so index.php stays visible there.
		'/^wp-content\/plugins\/all-in-one-wp-migration\/storage\/index\.(?:php|html)$/i',
	);

	/**
	 * Constructor.
	 *
	 * @param string      $base_path       WordPress installation root.
	 * @param array       $user_exclusions User-defined exclusion patterns.
	 * @param string|null $mu_dir          Must-use plugins folder; null for the one WordPress loads.
	 */
	public function __construct( $base_path, $user_exclusions = array(), $mu_dir = null ) {
		$this->base_path        = rtrim( $base_path, '/' );
		$this->exclude_patterns = $this->compile_patterns( $user_exclusions );
		if ( null === $mu_dir ) {
			$mu_dir = defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : $this->base_path . '/wp-content/mu-plugins';
		}
		$this->mu_dir = rtrim( $mu_dir, '/' );
	}

	/**
	 * Whether a WordPress root sits on a case-insensitive filesystem.
	 *
	 * Checks whether the uppercase spelling of wp-settings.php stats to
	 * the same inode as the real file. A planted file under that name
	 * on a case-sensitive host has its own inode, so it cannot switch
	 * the mode. Without a root the install root is probed once per
	 * request and the `segurium_integrity_case_insensitive_fs` filter
	 * overrides the answer.
	 *
	 * @param string|null $root Directory to probe; null for the install root.
	 * @return bool
	 */
	public static function filesystem_folds_case( $root = null ) {
		if ( null !== $root ) {
			return self::probe_case_folding( $root );
		}
		if ( null === self::$folds_case ) {
			self::$folds_case = self::probe_case_folding( Segurium_Path_Helpers::wp_root() );
		}
		return (bool) apply_filters( 'segurium_integrity_case_insensitive_fs', self::$folds_case );
	}

	/**
	 * Stat both spellings of wp-settings.php under a root.
	 *
	 * @param string $root Directory holding wp-settings.php.
	 * @return bool
	 */
	private static function probe_case_folding( $root ) {
		$root  = rtrim( $root, '/\\' );
		$lower = $root . '/wp-settings.php';
		$upper = $root . '/WP-SETTINGS.PHP';

		return is_file( $lower )
			&& is_file( $upper )
			&& fileinode( $lower ) === fileinode( $upper );
	}

	/**
	 * Check if a relative path is in the exclusion list.
	 *
	 * On a case-insensitive filesystem every spelling of a protected name
	 * opens the same file, so the comparison folds both sides. On a
	 * case-sensitive one a differently-cased name is a separate file that
	 * WordPress never loads, so it stays visible.
	 *
	 * @param string $relative_path Relative file path.
	 * @return bool
	 */
	public static function is_excluded( $relative_path ) {
		return self::matches_builtin( $relative_path, true );
	}

	/**
	 * Match a relative path against the built-in exclusions.
	 *
	 * @param string $relative_path Relative file path.
	 * @param bool   $content_guard Whether the wp-content guard applies.
	 * @return bool
	 */
	private static function matches_builtin( $relative_path, $content_guard ) {
		$excludes      = self::$builtin_excludes;
		$root_excludes = self::$builtin_root_excludes;

		if ( self::filesystem_folds_case() ) {
			if ( null === self::$folded_lists ) {
				self::$folded_lists = array(
					array_map( 'strtolower', self::$builtin_excludes ),
					array_map( 'strtolower', self::$builtin_root_excludes ),
				);
			}
			list( $excludes, $root_excludes ) = self::$folded_lists;
			$relative_path                    = strtolower( $relative_path );
		}

		$basename = basename( $relative_path );

		if ( in_array( $relative_path, $excludes, true ) ) {
			return true;
		}
		if ( in_array( $basename, $excludes, true ) ) {
			return true;
		}
		if ( in_array( $relative_path, $root_excludes, true ) ) {
			return true;
		}

		$ext = pathinfo( $basename, PATHINFO_EXTENSION );
		if ( ! empty( $ext ) && in_array( strtolower( $ext ), self::$builtin_exclude_extensions, true ) ) {
			return true;
		}

		foreach ( self::$builtin_exclude_patterns as $pattern ) {
			if ( ! $content_guard && self::CONTENT_GUARD_PATTERN === $pattern ) {
				continue;
			}
			if ( preg_match( $pattern, $relative_path ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Collect file hashes for WordPress core directories.
	 *
	 * @return array List of path/sha256 pairs.
	 */
	public function collect_core_hashes() {
		$hashes = array();

		$this->walk_directory( $this->base_path . '/wp-admin', $hashes, true, true );
		$this->walk_directory( $this->base_path . '/wp-includes', $hashes, true, true );
		$this->walk_directory( $this->base_path, $hashes, false, true );

		return $hashes;
	}

	/**
	 * Collect file hashes for a specific plugin.
	 *
	 * @param string $slug Plugin directory slug.
	 * @return array List of path/sha256 pairs.
	 */
	public function collect_plugin_hashes( $slug ) {
		$dir = $this->base_path . '/wp-content/plugins/' . $slug;
		if ( ! is_dir( $dir ) ) {
			return array();
		}

		$hashes = array();
		$this->walk_directory( $dir, $hashes, true, false );
		return $hashes;
	}

	/**
	 * Collect file hashes for a specific theme.
	 *
	 * @param string $slug Theme directory slug.
	 * @return array List of path/sha256 pairs.
	 */
	public function collect_theme_hashes( $slug ) {
		$dir = $this->base_path . '/wp-content/themes/' . $slug;
		if ( ! is_dir( $dir ) ) {
			return array();
		}

		$hashes = array();
		$this->walk_directory( $dir, $hashes, true, false );
		return $hashes;
	}

	/**
	 * Whether the must-use folder holds a file or a symlinked directory at any depth, or a directory that cannot be opened.
	 *
	 * @return bool
	 */
	public function has_mu_plugin_files() {
		return is_dir( $this->mu_dir ) && $this->dir_holds_entry( $this->mu_dir );
	}

	/**
	 * Collect file hashes for the must-use folder at all depths, paths relative to the folder.
	 *
	 * @param int $max_files The walk stops one file past this count and then hashes nothing: every pair carries an empty hash. 0 for no limit.
	 * @return array|null List of path/sha256 pairs; null when a directory or a file cannot be read.
	 */
	public function collect_mu_plugin_hashes( $max_files = 0 ) {
		$paths = array();
		if ( ! $this->list_mu_files( $this->mu_dir, '', $paths, (int) $max_files ) ) {
			return null;
		}

		$over_limit = $max_files > 0 && count( $paths ) > $max_files;
		$hashes     = array();
		foreach ( $paths as $path ) {
			$abs    = $this->mu_dir . '/' . $path;
			$sha256 = '';
			if ( ! $over_limit ) {
				$sha256 = is_link( $abs ) && is_dir( $abs )
					? hash( 'sha256', 'link:' . readlink( $abs ) )
					: Segurium_Fs::hash_file( 'sha256', $abs );
			}
			if ( false === $sha256 ) {
				clearstatcache( true, $abs );
				if ( file_exists( $abs ) ) {
					return null;
				}
				continue;
			}
			$hashes[] = array(
				'path'   => $path,
				'sha256' => $sha256,
			);
		}
		return $hashes;
	}

	/**
	 * List the files of a must-use directory that pass the exclusions. A symlinked directory is listed, not followed.
	 *
	 * @param string $dir       Directory to walk.
	 * @param string $prefix    Path of `$dir` relative to the must-use folder, with a trailing slash.
	 * @param array  $paths     Collected relative paths (by reference).
	 * @param int    $max_files The walk stops one file past this count; 0 for no limit.
	 * @return bool False when `$dir` or a directory below cannot be opened.
	 */
	private function list_mu_files( $dir, $prefix, array &$paths, $max_files ) {
		$handle = Segurium_Fs::opendir( $dir );
		if ( ! $handle ) {
			return false;
		}

		$readable = true;
		while ( $readable && false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}
			if ( $max_files > 0 && count( $paths ) > $max_files ) {
				break;
			}

			$path = $dir . '/' . $entry;

			if ( is_dir( $path ) && ! is_link( $path ) ) {
				$readable = $this->list_mu_files( $path, $prefix . $entry . '/', $paths, $max_files );
				continue;
			}

			if ( ! is_dir( $path ) && ! is_file( $path ) ) {
				continue;
			}

			// WordPress runs every top-level .php file of the folder, so a built-in name hides none of them.
			$relative = $this->make_relative( $path );
			$is_php   = 'php' === strtolower( pathinfo( $entry, PATHINFO_EXTENSION ) );
			if ( ( ! $is_php && self::matches_builtin( $relative, false ) ) || $this->is_user_excluded( $relative ) ) {
				continue;
			}

			$paths[] = $prefix . $entry;
		}

		closedir( $handle );
		return $readable;
	}

	/**
	 * Whether a directory holds a file or a symlinked directory at any depth, or a directory that cannot be opened.
	 *
	 * @param string $dir Directory to probe.
	 * @return bool
	 */
	private function dir_holds_entry( $dir ) {
		$handle = Segurium_Fs::opendir( $dir );
		if ( ! $handle ) {
			return true;
		}

		$found = false;
		while ( ! $found && false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}
			$path  = $dir . '/' . $entry;
			$found = is_dir( $path ) && ! is_link( $path )
				? $this->dir_holds_entry( $path )
				: ( is_dir( $path ) || is_file( $path ) );
		}

		closedir( $handle );
		return $found;
	}

	/**
	 * Recursively walk a directory collecting file hashes.
	 *
	 * @param string $dir             Directory to walk.
	 * @param array  $hashes          Collected hashes array (by reference).
	 * @param bool   $recursive       Whether to recurse into subdirectories.
	 * @param bool   $skip_wp_content Whether to skip wp-content subdirectories.
	 */
	private function walk_directory( $dir, &$hashes, $recursive, $skip_wp_content = false ) {
		$handle = Segurium_Fs::opendir( $dir );
		if ( ! $handle ) {
			return;
		}

		while ( false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}

			$path = $dir . '/' . $entry;

			if ( is_dir( $path ) ) {
				if ( $recursive && ! ( $skip_wp_content && $this->is_wp_content_dir( $path ) ) ) {
					$this->walk_directory( $path, $hashes, true, $skip_wp_content );
				}
				continue;
			}

			if ( ! is_file( $path ) ) {
				continue;
			}

			$relative = $this->make_relative( $path );

			if ( self::is_excluded( $relative ) ) {
				continue;
			}

			if ( $this->is_user_excluded( $relative ) ) {
				continue;
			}

			$sha256 = Segurium_Fs::hash_file( 'sha256', $path );
			if ( false === $sha256 ) {
				continue;
			}

			$hashes[] = array(
				'path'   => $relative,
				'sha256' => $sha256,
			);
		}

		closedir( $handle );
	}

	/**
	 * Check if a path is inside the wp-content directory.
	 *
	 * @param string $path Absolute path.
	 * @return bool
	 */
	private function is_wp_content_dir( $path ) {
		$relative = $this->make_relative( $path );
		return 0 === strpos( $relative, 'wp-content' );
	}

	/**
	 * Check if a file matches user-defined exclusion patterns.
	 *
	 * @param string $relative Relative file path.
	 * @return bool
	 */
	public function is_user_excluded( $relative ) {
		foreach ( $this->exclude_patterns as $regex ) {
			if ( preg_match( $regex, $relative ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Convert an absolute path to a path relative to the base.
	 *
	 * @param string $path Absolute path.
	 * @return string Relative path.
	 */
	private function make_relative( $path ) {
		$base = $this->base_path . '/';
		if ( 0 === strpos( $path, $base ) ) {
			return substr( $path, strlen( $base ) );
		}
		return $path;
	}

	/**
	 * Compile glob-style exclusion patterns into regex.
	 *
	 * @param array $patterns Glob patterns.
	 * @return array Compiled regex patterns.
	 */
	private function compile_patterns( $patterns ) {
		$compiled = array();
		foreach ( $patterns as $pattern ) {
			$pattern = trim( $pattern );
			if ( '' === $pattern || '*' === $pattern ) {
				continue;
			}
			$regex      = preg_quote( $pattern, '#' );
			$regex      = str_replace( '\\*', '.*', $regex );
			$compiled[] = '#(?:^|/)' . $regex . '$#i';
		}
		return $compiled;
	}
}
