'use strict';

/**
 * 用户存储模块（JSON 文件持久化，demo 规模适用）。
 *
 * 安全规则（服务端强制，与 LLM 无关）：
 * 1. 用户名全局唯一（归一化后大小写不敏感比对），且严格限制为 [a-zA-Z0-9_]，3-20 位
 * 2. 保留名黑名单：禁止注册权限相关名称（admin/system/root/管理员 等）
 * 3. create() 强制 role='user'，忽略调用方传入的任何角色 —— admin 只能由 seed 产生
 * 4. 昵称（nickname）为必填字段：字段缺失(undefined)拒绝（NICKNAME_REQUIRED）；显式上传 null 允许（不识别为空昵称，不触发 LLM）；空字符串/纯空白拒绝（NICKNAME_REQUIRED）；规则层敏感词检测 + LLM 语义审核（见 app.js 注册路由步骤 3/4.5）
 * 5. resourceBAccess（资源 B 只读授权）与 banned（封禁）只能由 admin 通过管理端点变更；
 *    create() 一律初始化为 false —— 注册流程永远不能自带授权或绕过封禁
 * 6. 管理类写操作（授权/封禁/删除）在 store 层再次拒绝以 admin 账号为目标（TARGET_IS_ADMIN），
 *    与路由层校验形成纵深防御
 */

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');

const { RULE_BLOCKLIST, checkRuleLayer } = require('./moderation');
const { computeCapabilities } = require('./permissions');

/** 权限相关保留名（小写），注册不可用（中文/空格项在新 ASCII-only 用户名规则下不可达，保留无害） */
const RESERVED_NAMES = [
  'admin', 'administrator', 'system', 'root', 'superuser', 'moderator',
  'official', 'support', 'staff', 'operator', 'webmaster', 'owner',
  '管理员', '系统', '官方', '客服', '版主', '版务', '坛主', '站长',
];

/**
 * 昵称敏感词列表 —— 单一来源，直接复用 moderation 的规则黑名单，避免两份列表漂移。
 */
const NICKNAME_SENSITIVE_WORDS = RULE_BLOCKLIST;

/**
 * 用户名归一化：全角→半角、转小写、去首尾空白、压缩连续空格。
 * 用于查重与保留名判断，不改变原始存储形式。
 */
function normalizeUsername(name) {
  let s = String(name || '');
  // 全角空格 U+3000 → 半角
  s = s.replace(/\u3000/g, ' ');
  // 全角 ASCII (U+FF01–U+FF5E) → 半角
  s = s.replace(/[\uFF01-\uFF5E]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) - 0xFEE0));
  s = s.trim().toLowerCase().replace(/\s+/g, ' ');
  return s;
}

/** 是否命中权限相关保留名 */
function isReservedName(name) {
  const n = normalizeUsername(name);
  return RESERVED_NAMES.includes(n);
}

/**
 * 用户名服务端校验（单一真实来源，取代旧 isValidUsernameFormat）。
 * 规则：3-20 位，仅 [a-zA-Z0-9_]，且不得为保留名。
 * @returns {{ok:boolean, code?:string, message?:string}}
 */
function validateUsername(username) {
  if (typeof username !== 'string') {
    return { ok: false, code: 'INVALID_INPUT', message: '用户名必须为字符串' };
  }
  const trimmed = username.trim();
  // 字符集校验优先于长度校验：使纯中文/非法字符明确返回 USERNAME_INVALID_CHAR
  // （避免像「张三」这类 2 字中文被误判为长度不足）。
  if (!/^[a-zA-Z0-9_]+$/.test(trimmed)) {
    return { ok: false, code: 'USERNAME_INVALID_CHAR', message: '用户名只能包含字母、数字和下划线（3-20 位）' };
  }
  if (trimmed.length < 3) {
    return { ok: false, code: 'USERNAME_TOO_SHORT', message: '用户名长度至少为 3 个字符' };
  }
  if (trimmed.length > 20) {
    return { ok: false, code: 'USERNAME_TOO_LONG', message: '用户名长度不能超过 20 个字符' };
  }
  if (isReservedName(trimmed)) {
    return { ok: false, code: 'USERNAME_RESERVED', message: '该用户名为系统保留名，禁止注册' };
  }
  return { ok: true };
}

/**
 * 规则层昵称敏感词检测：命中返回命中的敏感词原文，否则返回 null。
 * 复用 moderation.checkRuleLayer 的归一化与匹配逻辑。
 * @param {string} text
 * @returns {string|null}
 */
function checkNicknameSensitive(text) {
  const r = checkRuleLayer(text);
  return r ? r.word : null;
}

/**
 * 昵称服务端校验（必填字段，但显式 null 允许）。
 * 语义：字段缺失(undefined) → 必填拒绝（NICKNAME_REQUIRED）；
 *       显式上传 null → 允许（不识别为空昵称，不触发 LLM，不拒绝）；
 *       空字符串/纯空白 → 拒绝（NICKNAME_REQUIRED）；
 *       非空时长度 ≤20 且不得命中规则层敏感词（命中由 app 层返回 source:'rule'）。
 * @returns {{ok:boolean, code?:string, message?:string}}
 */
function validateNickname(nickname) {
  // 昵称必须上传：字段缺失（undefined，根本没传）→ 必填拒绝
  if (nickname === undefined) {
    return { ok: false, code: 'NICKNAME_REQUIRED', message: '昵称不能为空，请填写昵称' };
  }
  // 显式上传 null → 允许（不识别为空昵称，不触发 LLM，不拒绝）
  if (nickname === null) {
    return { ok: true };
  }
  const trimmed = String(nickname).trim();
  // 空字符串/纯空白 → 空昵称，拒绝
  if (trimmed.length === 0) {
    return { ok: false, code: 'NICKNAME_REQUIRED', message: '昵称不能为空，请填写昵称' };
  }
  if (trimmed.length > 20) {
    return { ok: false, code: 'NICKNAME_TOO_LONG', message: '昵称长度不能超过 20 个字符' };
  }
  const word = checkNicknameSensitive(trimmed);
  if (word) {
    return {
      ok: false,
      code: 'NICKNAME_VIOLATION',
      message: `昵称包含不当内容（命中敏感词：${word}），请更换后重试`,
    };
  }
  return { ok: true };
}

class DuplicateUsernameError extends Error {
  constructor(username) {
    super(`用户名已存在: ${username}`);
    this.code = 'USERNAME_TAKEN';
  }
}

class ReservedNameError extends Error {
  constructor(username) {
    super(`用户名为系统保留名，禁止注册: ${username}`);
    this.code = 'USERNAME_RESERVED';
  }
}

/**
 * 创建用户存储实例。
 * @param {string} filePath JSON 文件路径
 */
function createUserStore(filePath) {
  let users = [];
  let loaded = false;

  const SEED_PASSWORD_SALT_ROUNDS = 10;

  async function persist() {
    await fsp.mkdir(path.dirname(filePath), { recursive: true });
    await fsp.writeFile(filePath, JSON.stringify(users, null, 2), 'utf8');
  }

  async function load() {
    if (loaded) return;
    try {
      const raw = await fsp.readFile(filePath, 'utf8');
      users = JSON.parse(raw);
    } catch {
      users = [];
    }
    // seed：仅保证 admin 账号存在（幂等）。程序初始化后系统只有 admin 一个账号，
    // 其余账号（含历史 demo_user）一律不自动创建——注册流程产生普通用户，admin 由 seed 唯一产生。
    // [安全 F-1] 口令从环境变量读取，避免硬编码泄露；本地开发回退到默认值
    const adminPwd = process.env.ADMIN_SEED_PASSWORD || 'Admin@2026!';
    if (!users.some((u) => normalizeUsername(u.username) === 'admin')) {
      users.push({
        id: crypto.randomUUID(),
        username: 'admin',
        normalized: 'admin',
        passwordHash: await bcrypt.hash(adminPwd, SEED_PASSWORD_SALT_ROUNDS),
        role: 'admin',
        // admin 天然可见资源 B（不依赖该字段），此处置 true 仅为语义直观
        resourceBAccess: true,
        banned: false,
        pendingReview: false,
        moderation: { verdict: 'allow', category: null, reason: 'seed 账号', source: 'seed' },
        createdAt: new Date().toISOString(),
      });
    }
    // 旧数据回填：历史记录没有权限字段时按「最小权限」补齐，避免 undefined 被当作真值
    for (const u of users) {
      if (typeof u.resourceBAccess !== 'boolean') u.resourceBAccess = u.role === 'admin';
      if (typeof u.banned !== 'boolean') u.banned = false;
    }
    await persist();
    loaded = true;
  }

  /** 仅供测试：强制重新加载 */
  async function reload() {
    loaded = false;
    await load();
  }

  async function findByUsername(username) {
    await load();
    const n = normalizeUsername(username);
    return users.find((u) => (u.normalized || normalizeUsername(u.username)) === n) || null;
  }

  /**
   * 创建用户。忽略传入的 role，一律强制 'user'（权限由服务端唯一决定）。
   * @param {{username:string, password:string, role?:string, nickname?:string|null, pendingReview?:boolean, moderation?:object}} opts
   * @throws {ReservedNameError} 保留名
   * @throws {DuplicateUsernameError} 用户名重复
   */
  async function create({ username, password, role, nickname, pendingReview = false, moderation = null }) {
    await load();
    if (isReservedName(username)) throw new ReservedNameError(username);
    const normalized = normalizeUsername(username);
    if (users.some((u) => (u.normalized || normalizeUsername(u.username)) === normalized)) {
      throw new DuplicateUsernameError(username);
    }
    const user = {
      id: crypto.randomUUID(),
      username: String(username).trim(),
      normalized,
      passwordHash: await bcrypt.hash(password, SEED_PASSWORD_SALT_ROUNDS),
      role: 'user', // 强制默认角色，忽略 role 参数
      // 昵称已在校验层确认可空/超长/敏感词；此处仅存原值或 null
      nickname: (typeof nickname === 'string' && nickname.trim()) ? nickname.trim() : null,
      // 权限字段强制初始值：注册永远不能自带资源 B 授权，也不能自带解封状态
      resourceBAccess: false,
      banned: false,
      pendingReview: Boolean(pendingReview),
      moderation: moderation || { verdict: 'allow', category: null, reason: null, source: 'none' },
      createdAt: new Date().toISOString(),
    };
    users.push(user);
    await persist();
    return publicView(user);
  }

  /**
   * 对外投影：绝不包含 passwordHash。
   * capabilities 为服务端推导的能力快照，前端仅用于界面管控（后端每次请求都会重新推导）。
   */
  function publicView(u) {
    return {
      id: u.id,
      username: u.username,
      nickname: u.nickname ?? null,
      role: u.role,
      resourceBAccess: u.resourceBAccess === true,
      banned: u.banned === true,
      pendingReview: u.pendingReview,
      moderation: u.moderation,
      createdAt: u.createdAt,
      capabilities: computeCapabilities(u),
    };
  }

  async function listPendingReview() {
    await load();
    return users.filter((u) => u.pendingReview).map(publicView);
  }

  /** 按 id 精确查找（返回内部记录，供鉴权中间件读取最新角色/封禁状态） */
  async function findById(id) {
    await load();
    return users.find((u) => u.id === id) || null;
  }

  /** 全量用户清单（对外投影，按注册时间倒序），供管理面板渲染 */
  async function listAll() {
    await load();
    return [...users]
      .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))
      .map(publicView);
  }

  /**
   * 管理写操作的公共前置校验：目标必须存在，且不得为 admin 账号。
   * @returns {{ok:true, user:object}|{ok:false, code:string, message:string}}
   */
  function resolveManageTarget(id) {
    const target = users.find((u) => u.id === id);
    if (!target) {
      return { ok: false, code: 'USER_NOT_FOUND', message: '目标用户不存在' };
    }
    if (target.role === 'admin') {
      return {
        ok: false,
        code: 'TARGET_IS_ADMIN',
        message: '不允许对 admin 账号执行该操作（管理员权限受保护）',
      };
    }
    return { ok: true, user: target };
  }

  /**
   * 授权/撤销「资源 B 只读访问」。仅影响可见性，永不授予任何管理能力。
   * @param {string} id 目标用户 id
   * @param {boolean} granted true=授权，false=撤销
   */
  async function setResourceBAccess(id, granted) {
    await load();
    const found = resolveManageTarget(id);
    if (!found.ok) return found;
    found.user.resourceBAccess = granted === true;
    await persist();
    return { ok: true, user: publicView(found.user) };
  }

  /**
   * 封禁/解封用户。封禁后该账号无法登录，且已签发的 token 立即失效（见 auth 账号中间件）。
   */
  async function setBanned(id, banned) {
    await load();
    const found = resolveManageTarget(id);
    if (!found.ok) return found;
    found.user.banned = banned === true;
    await persist();
    return { ok: true, user: publicView(found.user) };
  }

  /** 删除用户（不可恢复）。admin 账号受保护，不可删除。 */
  async function remove(id) {
    await load();
    const found = resolveManageTarget(id);
    if (!found.ok) return found;
    const view = publicView(found.user);
    users = users.filter((u) => u.id !== id);
    await persist();
    return { ok: true, user: view };
  }

  async function stats() {
    await load();
    const sorted = [...users].sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
    return {
      totalUsers: users.length,
      adminCount: users.filter((u) => u.role === 'admin').length,
      pendingReviewCount: users.filter((u) => u.pendingReview).length,
      // 被授权只读访问资源 B 的非 admin 用户数
      grantedCount: users.filter((u) => u.role !== 'admin' && u.resourceBAccess === true).length,
      bannedCount: users.filter((u) => u.banned === true).length,
      recentRegistrations: sorted.slice(0, 20).map(publicView),
    };
  }

  return {
    load,
    reload,
    findByUsername,
    findById,
    listAll,
    create,
    setResourceBAccess,
    setBanned,
    remove,
    resolveManageTarget,
    listPendingReview,
    stats,
    publicView,
    validateUsername,
    validateNickname,
  };
}

module.exports = {
  normalizeUsername,
  isReservedName,
  validateUsername,
  validateNickname,
  checkNicknameSensitive,
  NICKNAME_SENSITIVE_WORDS,
  createUserStore,
  DuplicateUsernameError,
  ReservedNameError,
  RESERVED_NAMES,
};
