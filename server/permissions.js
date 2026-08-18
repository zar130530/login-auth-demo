'use strict';

/**
 * RBAC 能力矩阵 —— 权限判定的单一真实来源。
 *
 * 铁律（服务端强制，前端仅据此做体验层置灰，无法绕过）：
 * 1. 管理类能力（授权资源B / 封禁 / 删除用户）严格且仅 admin 角色持有，
 *    任何其他角色在任何条件下都不可获得 —— 包括已被授权访问资源 B 的用户。
 * 2. 非 admin 用户即使被授权访问资源 B，也只有「只读」权限：
 *    禁止任何修改、删除、权限调整操作。
 * 3. 能力永远由服务端依据数据库中的最新用户记录推导，
 *    绝不信任 JWT 里的角色快照，也绝不接受前端上报的能力声明。
 * 4. 授权字段 resourceBAccess 只影响「看得见」，永不影响「改得动」。
 */

/** 是否 admin 角色（唯一的管理身份判定入口） */
function isAdmin(user) {
  return Boolean(user) && user.role === 'admin';
}

/** 是否被显式授权查看资源 B（仅对非 admin 有意义；admin 天然可见） */
function hasResourceBGrant(user) {
  return Boolean(user) && user.resourceBAccess === true;
}

/**
 * 依据用户记录推导能力集合。
 * @param {{role?:string, resourceBAccess?:boolean}|null} user 数据库中的用户记录（非 JWT payload）
 * @returns {{
 *   viewResourceB:boolean, manageUsers:boolean, grantResourceB:boolean,
 *   banUser:boolean, deleteUser:boolean, readOnlyResourceB:boolean
 * }}
 */
function computeCapabilities(user) {
  const admin = isAdmin(user);
  const granted = hasResourceBGrant(user);
  return {
    // 可见性：admin 天然可见；非 admin 需被显式授权
    viewResourceB: admin || granted,
    // 以下管理能力严格仅 admin —— 非 admin 恒为 false，不受授权字段影响
    manageUsers: admin,
    grantResourceB: admin,
    banUser: admin,
    deleteUser: admin,
    // 只读标记：被授权但非 admin 的用户处于只读模式
    readOnlyResourceB: !admin && granted,
  };
}

/** 资源 B 的访问模式描述（供前端渲染与审计使用） */
function resourceBAccessMode(user) {
  if (isAdmin(user)) return 'admin';
  return hasResourceBGrant(user) ? 'readonly' : 'none';
}

module.exports = {
  isAdmin,
  hasResourceBGrant,
  computeCapabilities,
  resourceBAccessMode,
};
