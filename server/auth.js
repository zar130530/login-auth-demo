'use strict';

/**
 * 认证模块：bcrypt 密码哈希 + JWT 签发/校验 + Express 鉴权中间件。
 */

const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('node:crypto');

const { computeCapabilities } = require('./permissions');

const SALT_ROUNDS = 10;
const TOKEN_TTL_SECONDS = 60 * 60 * 12; // 12 小时

async function hashPassword(plain) {
  return bcrypt.hash(plain, SALT_ROUNDS);
}

async function verifyPassword(plain, hash) {
  return bcrypt.compare(plain, hash);
}

/** 未显式配置密钥时随机生成（重启失效，demo 可接受；生产必须配置 JWT_SECRET） */
function resolveSecret(secret) {
  return secret || crypto.randomBytes(32).toString('hex');
}

// 模块级缓存：同一进程内未配置密钥时复用同一随机密钥，保证签发/校验一致
const _fallbackSecret = crypto.randomBytes(32).toString('hex');
function stableSecret(secret) {
  return secret || _fallbackSecret;
}

function signToken(payload, secret) {
  return jwt.sign(payload, stableSecret(secret), { expiresIn: TOKEN_TTL_SECONDS });
}

function verifyToken(token, secret) {
  // [安全 F-8] 显式固定算法，纵深防御 alg:none 攻击
  return jwt.verify(token, stableSecret(secret), { algorithms: ['HS256'] });
}

/**
 * Express 中间件：要求有效 JWT（Authorization: Bearer <token>）。
 * 校验通过后挂载 req.user = { id, username, role }。
 */
function makeAuthMiddleware(secret) {
  return function authRequired(req, res, next) {
    const header = req.headers.authorization || '';
    const m = header.match(/^Bearer\s+(.+)$/i);
    if (!m) {
      return res.status(401).json({ error: '未登录或缺少令牌', code: 'UNAUTHORIZED' });
    }
    try {
      req.user = verifyToken(m[1], secret);
      next();
    } catch {
      return res.status(401).json({ error: '令牌无效或已过期', code: 'UNAUTHORIZED' });
    }
  };
}

/**
 * Express 中间件工厂：每个请求都从存储读取「最新」用户记录。必须置于 authRequired 之后。
 *
 * 存在的意义（安全关键）：JWT 是签发瞬间的快照。若只信任 token，
 * 管理员撤销授权、封禁或删除用户后，旧 token 在有效期内仍然畅通无阻。
 * 本中间件把权限判定基准从「token 快照」换成「数据库当前状态」，因此：
 *   - 被删除的账号 → 401 ACCOUNT_NOT_FOUND
 *   - 被封禁的账号 → 403 ACCOUNT_BANNED（旧 token 立即失效）
 *   - 角色/授权被变更 → 下一次请求立即生效
 * 同时用最新 role 覆盖 req.user.role，使下游 requireRole 也基于真实状态判定。
 */
function makeAccountMiddleware(store) {
  return async function accountRequired(req, res, next) {
    try {
      const account = req.user && req.user.id ? await store.findById(req.user.id) : null;
      if (!account) {
        return res.status(401).json({
          error: '账号不存在或已被删除，请重新登录',
          code: 'ACCOUNT_NOT_FOUND',
        });
      }
      if (account.banned === true) {
        return res.status(403).json({
          error: '账号已被管理员封禁，无法访问',
          code: 'ACCOUNT_BANNED',
        });
      }
      req.account = account;
      req.capabilities = computeCapabilities(account);
      // 以数据库最新角色覆盖 JWT 快照，防止「降级后旧 token 仍是 admin」
      req.user.role = account.role;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

/**
 * Express 中间件工厂：要求指定角色。必须置于 authRequired 之后。
 * 若链路中已挂载账号中间件，则 req.user.role 已同步为数据库最新角色。
 */
function requireRole(role) {
  return function (req, res, next) {
    const effectiveRole = req.account ? req.account.role : (req.user && req.user.role);
    if (effectiveRole !== role) {
      return res.status(403).json({
        error: `权限不足：该资源需要 ${role} 角色`,
        code: 'FORBIDDEN',
      });
    }
    next();
  };
}

/**
 * Express 中间件工厂：要求某项具体能力。必须置于账号中间件之后。
 * 能力由 permissions.computeCapabilities 依据数据库记录推导 —— 不接受前端上报。
 * @param {string} capability 能力名，如 'viewResourceB' / 'manageUsers' / 'deleteUser'
 * @param {string} [message] 自定义拒绝提示
 */
function requireCapability(capability, message) {
  return function (req, res, next) {
    const caps = req.capabilities || computeCapabilities(req.account || null);
    if (!caps[capability]) {
      return res.status(403).json({
        error: message || '权限不足：当前账号无该操作权限',
        code: 'FORBIDDEN',
        requiredCapability: capability,
      });
    }
    next();
  };
}

module.exports = {
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
  resolveSecret,
  makeAuthMiddleware,
  makeAccountMiddleware,
  requireRole,
  requireCapability,
  TOKEN_TTL_SECONDS,
};
