<?php
/*
 +--------------------------------------------------------------------+
 | Copyright CiviCRM LLC. All rights reserved.                        |
 |                                                                    |
 | This work is published under the GNU AGPLv3 license with some      |
 | permitted exceptions and without any warranty. For full license    |
 | and copyright information, see https://civicrm.org/licensing       |
 +--------------------------------------------------------------------+
 */

/**
 *
 * @package CRM
 * @copyright CiviCRM LLC https://civicrm.org/licensing
 */

/**
 *
 */
class CRM_Core_Permission_WordPress extends CRM_Core_Permission_Base {

  /**
   * Maximum number of entries kept in $checkCache before it is reset.
   */
  const CHECK_CACHE_LIMIT = 10000;

  /**
   * Results of check() for the rest of the request, keyed by site, user and permission.
   *
   * Each WP_User::has_cap() call runs every 'user_has_cap' filter, which plugins
   * that manage roles and capabilities hook into, and a page such as the contact
   * summary checks the same permissions hundreds of times.
   *
   * @var bool[]
   */
  private $checkCache = [];

  /**
   * Whether the WordPress actions that reset $checkCache have been registered.
   *
   * @var bool
   */
  private $checkCacheHooked = FALSE;

  /**
   * Given a permission string, check for access requirements
   *
   * @param string $str
   *   The permission to check.
   * @param int $userId
   *
   * @return bool
   *   true if yes, else false
   */
  public function check($str, $userId = NULL) {
    // Generic cms 'administer users' role tranlates to users with the 'edit_users' capability' in WordPress
    $str = $this->translatePermission($str, 'WordPress', [
      'administer users' => 'edit_users',
    ]);
    if ($str == CRM_Core_Permission::ALWAYS_DENY_PERMISSION) {
      return FALSE;
    }
    if ($str == CRM_Core_Permission::ALWAYS_ALLOW_PERMISSION) {
      return TRUE;
    }

    // CRM-15629
    // During some extern/* calls we don't bootstrap CMS hence
    // below constants are not set. In such cases, we don't need to
    // check permission, hence directly return TRUE
    if (!defined('ABSPATH') || !defined('WPINC')) {
      CRM_Utils_System::loadBootStrap();
    }

    require_once ABSPATH . WPINC . '/pluggable.php';

    // for administrators give them all permissions
    if (!function_exists('current_user_can')) {
      return TRUE;
    }

    $this->registerCheckCacheResets();
    $cacheKey = $this->getCheckCacheKey($str, $userId);
    if (!array_key_exists($cacheKey, $this->checkCache)) {
      if (count($this->checkCache) >= self::CHECK_CACHE_LIMIT) {
        $this->checkCache = [];
      }
      $this->checkCache[$cacheKey] = $this->checkCapability($str, $userId);
    }
    return $this->checkCache[$cacheKey];
  }

  /**
   * Forget the results of earlier permission checks.
   *
   * Runs when the current user changes or WordPress saves capabilities. Code
   * that changes capabilities some other way, such as a 'user_has_cap' filter
   * whose answer depends on its own data, can call it after a change:
   * `CRM_Core_Config::singleton()->userPermissionClass->clearCheckCache()`.
   */
  public function clearCheckCache(): void {
    $this->checkCache = [];
  }

  /**
   * Clear $checkCache when the current user changes or capabilities are saved.
   *
   * A user's roles and own capabilities are saved in the '{prefix}capabilities'
   * user meta (WP_User::set_role(), add_role(), add_cap()...), and the capabilities
   * of roles in the '{prefix}user_roles' option (WP_Role::add_cap()...).
   */
  private function registerCheckCacheResets(): void {
    if ($this->checkCacheHooked || !function_exists('add_action')) {
      return;
    }
    foreach (['set_current_user', 'grant_super_admin', 'revoke_super_admin'] as $action) {
      add_action($action, [$this, 'clearCheckCache']);
    }
    foreach (['added_user_meta', 'updated_user_meta', 'deleted_user_meta'] as $action) {
      add_action($action, function ($metaId, $userId, $metaKey) {
        if (str_ends_with((string) $metaKey, 'capabilities')) {
          $this->clearCheckCache();
        }
      }, 10, 3);
    }
    foreach (['added_option', 'updated_option', 'deleted_option'] as $action) {
      add_action($action, function ($option) {
        if (str_ends_with((string) $option, 'user_roles')) {
          $this->clearCheckCache();
        }
      });
    }
    $this->checkCacheHooked = TRUE;
  }

  /**
   * Build the $checkCache key for a permission check.
   *
   * Resolves the user as checkCapability() does: 0 means anonymous, any other
   * empty value means the current user. On multisite a user's capabilities
   * differ between sites, so the key includes the current site.
   *
   * @param string $str
   * @param int|null $userId
   *
   * @return string
   */
  private function getCheckCacheKey($str, $userId): string {
    if ($userId === 0) {
      $user = 'anon';
    }
    elseif ($userId) {
      $user = 'user:' . $userId;
    }
    else {
      $user = 'current:' . wp_get_current_user()->ID;
    }
    return get_current_blog_id() . '|' . $user . '|' . $str;
  }

  /**
   * Check a WordPress capability for a user, bypassing $checkCache.
   *
   * @param string $str
   *   The permission to check (already translated).
   * @param int|null $userId
   *
   * @return bool
   */
  private function checkCapability($str, $userId): bool {
    $user = $userId ? get_userdata($userId) : wp_get_current_user();

    if ($userId !== 0 && ($user->has_cap('super admin') || $user->has_cap('administrator'))) {
      return TRUE;
    }

    // Make string lowercase and convert spaces into underscore
    $str = CRM_Utils_String::munge(strtolower($str));

    if ($userId !== 0 && $user->exists()) {
      // Check whether the logged in user has the capabilitity
      if ($user->has_cap($str)) {
        return TRUE;
      }
    }
    else {
      //check the capabilities of Anonymous user)
      $roleObj = new WP_Roles();
      $anonObj = $roleObj->get_role('anonymous_user');
      if (!empty($anonObj->capabilities) && array_key_exists($str, $anonObj->capabilities)) {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * @inheritDoc
   */
  public function checkGroupRole($array) {
    // Determine access by role.
    $allowed = FALSE;
    foreach ($array as $role) {
      if (current_user_can($role)) {
        $allowed = TRUE;
        break;
      }
    }

    /**
     * Filters access by role.
     *
     * @param bool  $allowed Return FALSE to retain existing behaviour, return TRUE according to your needs.
     * @param array $array The array of role names.
     */
    return apply_filters('civicrm_permissions_check_group_role', $allowed, $array);
  }

  /**
   * @inheritDoc
   */
  public function getAvailablePermissions() {
    // We want to list *only* WordPress perms, so we'll *skip* Civi perms.
    $mungedCorePerms = array_map(
      function($str) {
        return CRM_Utils_String::munge(strtolower($str));
      },
      array_keys(\CRM_Core_Permission::basicPermissions(TRUE))
    );

    // WP doesn't have an API to list all capabilities. However, we can discover a
    // pretty good list by inspecting the (super)admin roles.
    $wpCaps = [];
    foreach (wp_roles()->roles as $wpRole) {
      $wpCaps = array_unique(array_merge(array_keys($wpRole['capabilities']), $wpCaps));
    }

    $permissions = parent::getAvailablePermissions();
    foreach ($wpCaps as $wpCap) {
      if (!in_array($wpCap, $mungedCorePerms)) {
        $permissions["WordPress:$wpCap"] = [
          'title' => "WordPress: $wpCap",
        ];
      }
    }
    return $permissions;
  }

  /**
   * @inheritDoc
   */
  public function isModulePermissionSupported() {
    return TRUE;
  }

  /**
   * @inheritDoc
   */
  public function upgradePermissions($permissions) {
  }

}
