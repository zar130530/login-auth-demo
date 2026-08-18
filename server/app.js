'use strict';

/**
 * Express 应用工厂：路由 + 鉴权中间件 + 错误处理。
 *
 * 权限铁律（全部服务端强制，与 LLM 无关）：
 * 1. create() 强制 role='user' —— 前端传 admin 也无效
 * 2. 保留名黑名单阻断注册
 * 3. 资源 B 的「可见」与「可改」彻底分离：
 *    - 可见：admin 天然可见；非 admin 需 admin 显式授权（resourceBAccess）
 *    - 可改：授权/撤销、封禁/解封、删除用户 —— 严格且仅 admin，
 *      已被授权的非 admin 用户一律只读，任何写操作 403
 * 4. 每个受保护请求都读取数据库最新账号状态（账号中间件），
 *    因此撤销授权 / 封禁 / 删除对已签发 token 立即生效
 * 5. LLM 仅做内容审核，其输出绝不参与角色/权限决策
 */

const express = require('express');
const path = require('node:path');
const { createUserStore, validateUsername, validateNickname, isReservedName, DuplicateUsernameError, ReservedNameError } = require('./store');
const {
  verifyPassword,
  signToken,
  makeAuthMiddleware,
  makeAccountMiddleware,
  requireRole,
  requireCapability,
} = require('./auth');
const { resourceBAccessMode } = require('./permissions');
const { checkUsername, checkNickname } = require('./moderation');

/** 公告板 Mock 数据（资源 A） */
const ANNOUNCEMENTS = [
  { id: 1, title: '欢迎使用登录授权 Demo', author: 'admin', time: '2026-08-17', body: '本系统演示基于角色的资源访问控制。默认用户可阅读公告板，仅管理员可访问管理面板。' },
  { id: 2, title: '安全说明', author: 'admin', time: '2026-08-17', body: '所有权限判定均在服务端完成，前端按钮置灰仅为体验优化，无法绕过后端校验。' },
];

function jsonBody() {
  return express.json({ limit: '64kb' });
}

/** 统一错误响应 */
function fail(res, status, code, message, extra = {}) {
  return res.status(status).json({ error: message, code, ...extra });
}

/**
 * [安全 F-4] 轻量内存速率限制（按 IP）。
 * demo 规模适用；生产应换 Redis 共享存储。
 */
function rateLimit({ windowMs = 60_000, max = 10 }) {
  const hits = new Map(); // ip -> { count, resetAt }
  return function (req, res, next) {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    const now = Date.now();
    let rec = hits.get(ip);
    if (!rec || now > rec.resetAt) {
      rec = { count: 0, resetAt: now + windowMs };
      hits.set(ip, rec);
    }
    rec.count++;
    if (rec.count > max) {
      res.setHeader('Retry-After', Math.ceil((rec.resetAt - now) / 1000));
      return fail(res, 429, 'RATE_LIMITED', '请求过于频繁，请稍后再试');
    }
    next();
  };
}

/**
 * @param {{store:object, jwtSecret?:string, moderationConfig?:object}} opts
 */
function createApp(opts = {}) {
  const store = opts.store || createUserStore(path.join(process.cwd(), 'data', 'users.json'));
  const jwtSecret = opts.jwtSecret || process.env.JWT_SECRET;
  const moderationConfig = opts.moderationConfig || {
    apiKey: process.env.LLM_API_KEY || '',
    baseUrl: process.env.LLM_BASE_URL || 'https://api.deepseek.com',
    model: process.env.LLM_MODEL || 'deepseek-chat',
  };

  const app = express();
  app.use(jsonBody());

  // 静态前端
  // [体验] 非生产环境禁用缓存，避免旧 app.js / style.css 被浏览器缓存导致「改了没生效 / 按钮无反馈」
  app.use(express.static(path.join(__dirname, '..', 'public'), {
    setHeaders(res) {
      if (process.env.NODE_ENV !== 'production') {
        res.setHeader('Cache-Control', 'no-store');
      }
    },
  }));

  // [安全 F-4] 注册/登录限频：每 IP 每分钟 10 次
  const authRateLimit = rateLimit({ windowMs: 60_000, max: 10 });

  // ---- 注册 ----
  app.post('/api/register', authRateLimit, async (req, res) => {
    const { username, password, nickname } = req.body || {};

    // 0. 基本参数校验（密码至少 6 位）
    if (typeof username !== 'string' || typeof password !== 'string' || password.length < 6) {
      return fail(res, 400, 'INVALID_INPUT', '用户名或密码不合法（密码至少 6 位）');
    }

    // 1. 用户名校验（格式 3-20 位 ASCII + 保留名，单一真实来源）
    const uCheck = store.validateUsername(username);
    if (!uCheck.ok) {
      return fail(res, 400, uCheck.code, uCheck.message);
    }

    // 2. 用户名重复检查（先于 LLM，避免浪费 token）
    const existing = await store.findByUsername(username);
    if (existing) {
      return fail(res, 400, 'USERNAME_TAKEN', '用户名已存在');
    }

    // 3. 昵称校验（必填：字段缺失拒绝；显式 null 允许；空字符串/纯空白拒绝；规则层敏感词不经 LLM）
    const nCheck = store.validateNickname(nickname);
    if (!nCheck.ok) {
      const extra = nCheck.code === 'NICKNAME_VIOLATION' ? { source: 'rule' } : {};
      return fail(res, 400, nCheck.code, nCheck.message, extra);
    }

    // 4. 用户名 LLM 内容审核（仅审核，不参与权限）
    const moderation = await checkUsername(username, moderationConfig);
    if (moderation.verdict === 'deny') {
      return fail(res, 400, 'USERNAME_VIOLATION', `用户名包含违规内容：${moderation.reason}`, {
        category: moderation.category,
        source: moderation.source,
      });
    }

    // 4.5 昵称 LLM 语义级审核（与用户名共用两层流水线；空昵称不审核）
    let nicknameModeration = null;
    if (nickname && String(nickname).trim()) {
      nicknameModeration = await checkNickname(String(nickname).trim(), moderationConfig);
      if (nicknameModeration.verdict === 'deny') {
        return fail(res, 400, 'NICKNAME_VIOLATION', `昵称包含违规内容：${nicknameModeration.reason}`, {
          category: nicknameModeration.category,
          source: nicknameModeration.source,
        });
      }
    }

    // 5. 落库（role 强制 user，pendingReview 由任一审核结果的待复审决定；nickname 可空）
    try {
      const user = await store.create({
        username,
        password,
        nickname,
        pendingReview:
          moderation.pendingReview === true ||
          (nicknameModeration && nicknameModeration.pendingReview === true),
        moderation: {
          username: { verdict: moderation.verdict, reason: moderation.reason, source: moderation.source },
          nickname: nicknameModeration
            ? { verdict: nicknameModeration.verdict, reason: nicknameModeration.reason, source: nicknameModeration.source }
            : null,
        },
      });
      return res.status(201).json({
        message: '注册成功',
        user,
        moderation: {
          username: { verdict: moderation.verdict, reason: moderation.reason, source: moderation.source },
          nickname: nicknameModeration
            ? { verdict: nicknameModeration.verdict, reason: nicknameModeration.reason, source: nicknameModeration.source }
            : null,
        },
      });
    } catch (err) {
      if (err instanceof DuplicateUsernameError) {
        return fail(res, 400, 'USERNAME_TAKEN', err.message);
      }
      if (err instanceof ReservedNameError) {
        return fail(res, 400, 'USERNAME_RESERVED', err.message);
      }
      return fail(res, 500, 'INTERNAL', '注册失败');
    }
  });

  // ---- 登录 ----
  app.post('/api/login', authRateLimit, async (req, res) => {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string') {
      return fail(res, 400, 'INVALID_INPUT', '用户名或密码缺失');
    }
    const user = await store.findByUsername(username);
    if (!user) {
      // [安全 F-7] 用户不存在时也执行一次假 bcrypt 比较，抹平时序侧信道
      await verifyPassword(password, '$2a$10$abcdefghijklmnopqrstuvC');
      return fail(res, 401, 'AUTH_FAILED', '用户名或密码错误');
    }
    const ok = await verifyPassword(password, user.passwordHash);
    if (!ok) {
      return fail(res, 401, 'AUTH_FAILED', '用户名或密码错误');
    }
    // 封禁拦截置于密码校验之后，避免暴露「该账号是否存在/是否被封」给攻击者做账号枚举
    if (user.banned === true) {
      return fail(res, 403, 'ACCOUNT_BANNED', '账号已被管理员封禁，无法登录');
    }
    const token = signToken({ id: user.id, username: user.username, role: user.role }, jwtSecret);
    return res.json({
      token,
      user: store.publicView(user),
      expiresIn: 43200,
    });
  });

  // ---- 以下需登录 ----
  // 双层：authRequired 校验 token 签名/有效期；accountRequired 读取数据库最新状态
  // （封禁/删除/降级立即生效，不等 token 过期）
  const authRequired = makeAuthMiddleware(jwtSecret);
  const accountRequired = makeAccountMiddleware(store);
  const auth = [authRequired, accountRequired];

  app.get('/api/me', ...auth, async (req, res) => {
    res.json({ user: store.publicView(req.account) });
  });

  // 资源 A：任意已登录用户
  app.get('/api/resource/a', ...auth, (req, res) => {
    res.json({
      resource: 'A',
      name: '社区公告板',
      announcements: ANNOUNCEMENTS,
      viewer: req.user.username,
    });
  });

  // 资源 B：admin 天然可见；非 admin 需被 admin 显式授权（未授权 403）
  // 注意：能否「看见」与能否「修改」是两件事 —— 写操作全部收敛到 /api/admin/* 且仅 admin。
  app.get(
    '/api/resource/b',
    ...auth,
    requireCapability('viewResourceB', '权限不足：资源 B 需要 admin 角色或管理员授予的查看权限'),
    async (req, res) => {
      const caps = req.capabilities;
      const mode = resourceBAccessMode(req.account);
      const stats = await store.stats();
      const pendingReview = await store.listPendingReview();
      res.json({
        resource: 'B',
        name: '管理面板',
        viewer: req.user.username,
        // 访问模式：admin=完全控制；readonly=仅查看（禁止任何写操作）
        access: {
          mode,
          readOnly: mode !== 'admin',
          capabilities: caps,
        },
        metrics: {
          totalUsers: stats.totalUsers,
          adminCount: stats.adminCount,
          pendingReviewCount: stats.pendingReviewCount,
          grantedCount: stats.grantedCount,
          bannedCount: stats.bannedCount,
        },
        // 用户清单：只读用户同样可见（这是「查看权限」的内容本身），
        // 但前端不会为其渲染任何操作控件，后端也会拦截其所有写请求。
        users: await store.listAll(),
        pendingReview,
        recentRegistrations: stats.recentRegistrations,
        systemLog: [
          { time: '2026-08-17 12:00', event: '系统初始化', detail: 'seed 账号已就绪' },
          { time: '2026-08-17 12:01', event: '权限策略', detail: '资源B：admin 完全控制，被授权用户只读' },
        ],
      });
    },
  );

  // ---- 管理端点：严格且仅 admin（能力校验 + 目标防护，写操作全部集中于此） ----

  /** 统一解析管理操作的目标用户 id，并拒绝以自身为目标 */
  function resolveTargetId(req, res) {
    const id = String(req.params.id || '');
    if (!id) {
      fail(res, 400, 'INVALID_INPUT', '缺少目标用户 id');
      return null;
    }
    if (req.account && id === req.account.id) {
      fail(res, 400, 'CANNOT_TARGET_SELF', '不能对自己执行该操作');
      return null;
    }
    return id;
  }

  /** 把 store 返回的失败码映射为 HTTP 状态 */
  function sendManageFailure(res, result) {
    const status = result.code === 'USER_NOT_FOUND' ? 404 : 403;
    return fail(res, status, result.code, result.message);
  }

  // 用户清单（管理用）
  app.get(
    '/api/admin/users',
    ...auth,
    requireCapability('manageUsers', '权限不足：用户管理仅 admin 角色可用'),
    async (req, res) => {
      res.json({ users: await store.listAll(), total: (await store.stats()).totalUsers });
    },
  );

  // 授权 / 撤销「资源 B 只读访问」
  app.patch(
    '/api/admin/users/:id/access',
    ...auth,
    requireCapability('grantResourceB', '权限不足：调整资源 B 访问权限仅 admin 角色可执行'),
    async (req, res) => {
      const id = resolveTargetId(req, res);
      if (!id) return undefined;
      const { granted } = req.body || {};
      if (typeof granted !== 'boolean') {
        return fail(res, 400, 'INVALID_INPUT', '参数 granted 必须为布尔值');
      }
      const result = await store.setResourceBAccess(id, granted);
      if (!result.ok) return sendManageFailure(res, result);
      return res.json({
        message: granted ? '已授予资源 B 只读访问权限' : '已撤销资源 B 访问权限',
        user: result.user,
      });
    },
  );

  // 封禁 / 解封用户
  app.patch(
    '/api/admin/users/:id/ban',
    ...auth,
    requireCapability('banUser', '权限不足：封禁用户仅 admin 角色可执行'),
    async (req, res) => {
      const id = resolveTargetId(req, res);
      if (!id) return undefined;
      const { banned } = req.body || {};
      if (typeof banned !== 'boolean') {
        return fail(res, 400, 'INVALID_INPUT', '参数 banned 必须为布尔值');
      }
      const result = await store.setBanned(id, banned);
      if (!result.ok) return sendManageFailure(res, result);
      return res.json({
        message: banned ? '用户已封禁（其已登录的令牌立即失效）' : '用户已解封',
        user: result.user,
      });
    },
  );

  // 删除用户（不可恢复）
  app.delete(
    '/api/admin/users/:id',
    ...auth,
    requireCapability('deleteUser', '权限不足：删除用户仅 admin 角色可执行'),
    async (req, res) => {
      const id = resolveTargetId(req, res);
      if (!id) return undefined;
      const result = await store.remove(id);
      if (!result.ok) return sendManageFailure(res, result);
      return res.json({ message: '用户已删除', user: result.user });
    },
  );

  // 管理员调试工具：实时查看用户名 LLM 违规判定结果与理由（仅 admin）
  app.get('/api/moderation/preview', ...auth, requireRole('admin'), async (req, res) => {
    const username = typeof req.query.username === 'string' ? req.query.username : '';
    if (!username) {
      return fail(res, 400, 'INVALID_INPUT', '缺少 username 查询参数');
    }
    const verdict = await checkUsername(username, moderationConfig);
    res.json({ username, ...verdict });
  });

  // 404
  app.use((req, res) => fail(res, 404, 'NOT_FOUND', '接口不存在'));

  // 错误兜底
  app.use((err, req, res, next) => {
    if (err && err.type === 'entity.parse.failed') {
      return fail(res, 400, 'INVALID_JSON', '请求体不是合法 JSON');
    }
    next(err);
  });

  return app;
}

module.exports = { createApp };
