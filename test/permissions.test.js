'use strict';

/**
 * 权限控制专项测试：资源 B 管理面板 RBAC 铁律验证。
 *
 * 覆盖：
 *  - 能力矩阵（computeCapabilities / resourceBAccessMode）单元
 *  - 只读用户越权拦截（viewResourceB 为真，但任何写操作 403）
 *  - 撤销授权 / 封禁 / 删除“对已签发 token 立即生效”
 *  - admin 账号受保护（路由层拒绝自操 + store 层拒绝 admin 目标，纵深防御）
 *  - 404 / 400 / 401 边界
 */

const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const { createApp } = require('../server/app.js');
const { createUserStore } = require('../server/store.js');
const { computeCapabilities, resourceBAccessMode } = require('../server/permissions.js');

function tempFile() {
  return path.join(os.tmpdir(), `perm-test-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
}

/** mock LLM：按用户名映射判定结果（与 app.test.js 保持一致） */
function mockLlm(denyNames = []) {
  return async (url, init) => {
    const body = JSON.parse(init.body);
    const userMsg = body.messages.find((m) => m.role === 'user').content;
    const m = userMsg.match(/<<<([\s\S]+?)>>>/);
    const name = m ? m[1] : '';
    const violation = denyNames.includes(name);
    return {
      ok: true,
      json: async () => ({
        choices: [{
          message: {
            content: JSON.stringify({
              violation,
              category: violation ? '仿冒身份' : null,
              reason: violation ? `mock 判定违规: ${name}` : '正常用户名',
              confidence: 0.9,
            }),
          },
        }],
      }),
    };
  };
}

async function startServer(t, opts = {}) {
  const { denyNames = [] } = opts;
  const store = createUserStore(tempFile());
  const app = createApp({
    store,
    jwtSecret: 'test-secret',
    moderationConfig: { apiKey: 'k', baseUrl: 'http://llm.test', model: 'm', fetchImpl: mockLlm(denyNames) },
  });
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${server.address().port}`;
  t.after(() => new Promise((r) => server.close(r)));
  return { base, store, api: (p, opt) => fetch(base + p, opt) };
}

async function registerAndLogin(api, username, password = 'Passw0rd!', nickname = '默认昵称') {
  const body = { username, password };
  if (nickname !== undefined) body.nickname = nickname;
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const login = await api('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const loginBody = login.status === 200 ? await login.json() : {};
  return { reg, login, token: loginBody.token };
}

const authHeader = (token) => ({ Authorization: `Bearer ${token}` });

/** 带鉴权头与 JSON 体的请求封装（写操作必须带 Content-Type，否则 express 不解析 body） */
function authed(api, token, method, p, body) {
  const headers = authHeader(token);
  const opt = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  return api(p, opt);
}

/** 管理员登录（seed 账号，口令见 store.js 默认种子） */
async function adminLogin(api) {
  const login = await api('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: 'Admin@2026!' }),
  });
  assert.strictEqual(login.status, 200, 'admin 应能登录');
  return (await login.json()).token;
}

// ---------------------------------------------------------------------------
// 一、能力矩阵单元
// ---------------------------------------------------------------------------

test('computeCapabilities: admin 拥有全部管理能力且非只读', () => {
  const caps = computeCapabilities({ role: 'admin', resourceBAccess: false });
  assert.strictEqual(caps.viewResourceB, true);
  assert.strictEqual(caps.manageUsers, true);
  assert.strictEqual(caps.grantResourceB, true);
  assert.strictEqual(caps.banUser, true);
  assert.strictEqual(caps.deleteUser, true);
  assert.strictEqual(caps.readOnlyResourceB, false);
});

test('computeCapabilities: 普通未授权用户无任何管理/查看能力', () => {
  const caps = computeCapabilities({ role: 'user', resourceBAccess: false });
  assert.strictEqual(caps.viewResourceB, false);
  assert.strictEqual(caps.manageUsers, false);
  assert.strictEqual(caps.grantResourceB, false);
  assert.strictEqual(caps.banUser, false);
  assert.strictEqual(caps.deleteUser, false);
  assert.strictEqual(caps.readOnlyResourceB, false);
});

test('computeCapabilities: 被授权的非 admin 仅可见、只读，绝无管理能力', () => {
  const caps = computeCapabilities({ role: 'user', resourceBAccess: true });
  assert.strictEqual(caps.viewResourceB, true, '被授权用户应可见资源 B');
  assert.strictEqual(caps.readOnlyResourceB, true, '被授权非 admin 应处于只读');
  assert.strictEqual(caps.manageUsers, false);
  assert.strictEqual(caps.grantResourceB, false, '授权字段不得授予管理能力');
  assert.strictEqual(caps.banUser, false);
  assert.strictEqual(caps.deleteUser, false);
});

test('resourceBAccessMode: admin/readonly/none 三态正确', () => {
  assert.strictEqual(resourceBAccessMode({ role: 'admin' }), 'admin');
  assert.strictEqual(resourceBAccessMode({ role: 'user', resourceBAccess: true }), 'readonly');
  assert.strictEqual(resourceBAccessMode({ role: 'user', resourceBAccess: false }), 'none');
});

// ---------------------------------------------------------------------------
// 二、store 层防护（admin 目标 / 不存在）
// ---------------------------------------------------------------------------

test('resolveManageTarget: 以 admin 为目标被拒绝（TARGET_IS_ADMIN）', async (t) => {
  const { store } = await startServer(t);
  const admin = await store.findByUsername('admin');
  const r = store.resolveManageTarget(admin.id);
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'TARGET_IS_ADMIN');
});

test('resolveManageTarget: 目标不存在返回 USER_NOT_FOUND', async (t) => {
  const { store } = await startServer(t);
  const r = store.resolveManageTarget('no-such-id');
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'USER_NOT_FOUND');
});

test('setBanned/setResourceBAccess/remove 对 admin 目标均返回 TARGET_IS_ADMIN', async (t) => {
  const { store } = await startServer(t);
  const admin = await store.findByUsername('admin');
  assert.strictEqual((await store.setBanned(admin.id, true)).code, 'TARGET_IS_ADMIN');
  assert.strictEqual((await store.setResourceBAccess(admin.id, true)).code, 'TARGET_IS_ADMIN');
  assert.strictEqual((await store.remove(admin.id)).code, 'TARGET_IS_ADMIN');
});

// ---------------------------------------------------------------------------
// 三、publicView 投影安全（绝不泄露 passwordHash）
// ---------------------------------------------------------------------------

test('publicView 包含 capabilities/resourceBAccess/banned 且不含 passwordHash', async (t) => {
  const { api, store } = await startServer(t);
  const { reg } = await registerAndLogin(api, 'projuser');
  const view = (await reg.json()).user;
  assert.ok('capabilities' in view, '应含 capabilities');
  assert.strictEqual(view.capabilities.manageUsers, false);
  assert.strictEqual(view.resourceBAccess, false);
  assert.strictEqual(view.banned, false);
  assert.strictEqual('passwordHash' in view, false, '严禁泄露 passwordHash');
  // store.publicView 同样不包含 passwordHash
  const u = await store.findByUsername('projuser');
  const pv = store.publicView(u);
  assert.strictEqual('passwordHash' in pv, false);
});

// ---------------------------------------------------------------------------
// 四、角色隔离：管理端点严格仅 admin
// ---------------------------------------------------------------------------

test('admin 可读取用户清单；非 admin 即使被授权资源 B 也 403', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);

  // admin 列表
  const list = await api('/api/admin/users', { headers: authHeader(adminToken) });
  assert.strictEqual(list.status, 200);
  assert.ok(Array.isArray((await list.json()).users));

  // 注册一个普通用户并授权资源 B
  const { reg, token } = await registerAndLogin(api, 'viewer');
  const viewerId = (await reg.json()).user.id;
  const grant = await authed(api, adminToken, 'PATCH', `/api/admin/users/${viewerId}/access`, { granted: true });
  assert.strictEqual(grant.status, 200);

  // 该用户能看资源 B
  const b = await api('/api/resource/b', { headers: authHeader(token) });
  assert.strictEqual(b.status, 200);

  // 但该用户访问任何 admin 端点都被拒
  const listAsViewer = await api('/api/admin/users', { headers: authHeader(token) });
  assert.strictEqual(listAsViewer.status, 403);
  assert.strictEqual((await listAsViewer.json()).code, 'FORBIDDEN');
});

test('只读用户：资源 B 可见但全部写操作 403（授权/封禁/删除/列表）', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);

  const { reg, token } = await registerAndLogin(api, 'readonlyuser');
  const uid = (await reg.json()).user.id;

  // 授权
  const g = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/access`, { granted: true });
  assert.strictEqual(g.status, 200);

  // 资源 B 可见且为只读模式
  const b = await api('/api/resource/b', { headers: authHeader(token) });
  assert.strictEqual(b.status, 200);
  const bData = await b.json();
  assert.strictEqual(bData.access.mode, 'readonly');
  assert.strictEqual(bData.access.readOnly, true);
  assert.strictEqual(bData.access.capabilities.manageUsers, false);

  // 注册一个「受害者」用于测试只读用户越权
  const victim = await registerAndLogin(api, 'victim01');
  const victimId = victim.reg.status === 201 ? (await victim.reg.json()).user.id : null;

  // 越权尝试写操作 —— 全部 403
  const tryWrite = async (method, p, body) => {
    const r = await authed(api, token, method, p, body);
    assert.strictEqual(r.status, 403, `${method} ${p} 应为 403`);
    const bj = await r.json();
    assert.ok(bj.code === 'FORBIDDEN' || bj.requiredCapability, `${method} ${p} 应被拒绝`);
  };
  await tryWrite('PATCH', `/api/admin/users/${victimId}/access`, { granted: true });
  await tryWrite('PATCH', `/api/admin/users/${victimId}/ban`, { banned: true });
  await tryWrite('DELETE', `/api/admin/users/${victimId}`, {});
  // 列表端点
  const listR = await api('/api/admin/users', { headers: authHeader(token) });
  assert.strictEqual(listR.status, 403);
});

// ---------------------------------------------------------------------------
// 五、即时生效：撤销 / 封禁 / 删除对已签发 token 立即生效
// ---------------------------------------------------------------------------

test('撤销资源 B 授权后立即生效（无需重新登录）', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);
  const { reg, token } = await registerAndLogin(api, 'revokee');
  const uid = (await reg.json()).user.id;

  const g1 = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/access`, { granted: true });
  assert.strictEqual(g1.status, 200);
  assert.strictEqual((await api('/api/resource/b', { headers: authHeader(token) })).status, 200);

  // 撤销
  const rev = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/access`, { granted: false });
  assert.strictEqual(rev.status, 200);

  // 同一 token 立即变回 403
  const after = await api('/api/resource/b', { headers: authHeader(token) });
  assert.strictEqual(after.status, 403);
  assert.strictEqual((await after.json()).code, 'FORBIDDEN');
});

test('封禁立即生效：旧 token 访问 403 ACCOUNT_BANNED，重新登录也 403', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);
  const { reg, token } = await registerAndLogin(api, 'bannee');
  const uid = (await reg.json()).user.id;

  // 封禁
  const ban = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/ban`, { banned: true });
  assert.strictEqual(ban.status, 200);

  // 旧 token 立即失效
  const me = await api('/api/me', { headers: authHeader(token) });
  assert.strictEqual(me.status, 403);
  assert.strictEqual((await me.json()).code, 'ACCOUNT_BANNED');

  // 重新登录也被拒（封禁检查置于密码校验后）
  const relogin = await api('/api/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'bannee', password: 'Passw0rd!' }),
  });
  assert.strictEqual(relogin.status, 403);
  assert.strictEqual((await relogin.json()).code, 'ACCOUNT_BANNED');
});

test('解封后账号恢复访问', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);
  const { reg, token } = await registerAndLogin(api, 'unbannee');
  const uid = (await reg.json()).user.id;

  const b1 = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/ban`, { banned: true });
  assert.strictEqual(b1.status, 200);
  assert.strictEqual((await api('/api/me', { headers: authHeader(token) })).status, 403);

  const b2 = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/ban`, { banned: false });
  assert.strictEqual(b2.status, 200);
  assert.strictEqual((await api('/api/me', { headers: authHeader(token) })).status, 200);
});

test('删除立即生效：旧 token 访问 401 ACCOUNT_NOT_FOUND', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);
  const { reg, token } = await registerAndLogin(api, 'deletee');
  const uid = (await reg.json()).user.id;

  const del = await api(`/api/admin/users/${uid}`, { method: 'DELETE', headers: authHeader(adminToken) });
  assert.strictEqual(del.status, 200);
  assert.strictEqual((await del.json()).user.username, 'deletee');

  const me = await api('/api/me', { headers: authHeader(token) });
  assert.strictEqual(me.status, 401);
  assert.strictEqual((await me.json()).code, 'ACCOUNT_NOT_FOUND');
});

// ---------------------------------------------------------------------------
// 六、admin 账号受保护：拒绝自操 + 拒绝以 admin 为目标
// ---------------------------------------------------------------------------

test('管理员不能对自己执行任何管理操作（CANNOT_TARGET_SELF）', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);
  const me = await api('/api/me', { headers: authHeader(adminToken) });
  const adminId = (await me.json()).user.id;

  const selfBan = await authed(api, adminToken, 'PATCH', `/api/admin/users/${adminId}/ban`, { banned: true });
  assert.strictEqual(selfBan.status, 400);
  assert.strictEqual((await selfBan.json()).code, 'CANNOT_TARGET_SELF');

  const selfAccess = await authed(api, adminToken, 'PATCH', `/api/admin/users/${adminId}/access`, { granted: true });
  assert.strictEqual(selfAccess.status, 400);
  assert.strictEqual((await selfAccess.json()).code, 'CANNOT_TARGET_SELF');

  const selfDelete = await api(`/api/admin/users/${adminId}`, { method: 'DELETE', headers: authHeader(adminToken) });
  assert.strictEqual(selfDelete.status, 400);
  assert.strictEqual((await selfDelete.json()).code, 'CANNOT_TARGET_SELF');
});

test('管理员不能操作另一个 admin 账号（TARGET_IS_ADMIN，纵深防御）', async (t) => {
  const { api, store } = await startServer(t);
  const adminToken = await adminLogin(api);

  // 通过 store 直接把一个普通用户提升为 admin（仅用于测试目标防护）
  const { reg } = await registerAndLogin(api, 'secondadmin');
  const uid = (await reg.json()).user.id;
  const rec = await store.findById(uid);
  rec.role = 'admin'; // 直接改写内存记录，触发 TARGET_IS_ADMIN 分支

  const ban = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/ban`, { banned: true });
  assert.strictEqual(ban.status, 403);
  assert.strictEqual((await ban.json()).code, 'TARGET_IS_ADMIN');
});

// ---------------------------------------------------------------------------
// 七、边界：400 / 404 / 401
// ---------------------------------------------------------------------------

test('PATCH access 缺少/非布尔 granted → 400 INVALID_INPUT', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);
  const { reg } = await registerAndLogin(api, 'boundary');
  const uid = (await reg.json()).user.id;

  const missing = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/access`, {});
  assert.strictEqual(missing.status, 400);
  assert.strictEqual((await missing.json()).code, 'INVALID_INPUT');

  const notBool = await authed(api, adminToken, 'PATCH', `/api/admin/users/${uid}/access`, { granted: 'yes' });
  assert.strictEqual(notBool.status, 400);
  assert.strictEqual((await notBool.json()).code, 'INVALID_INPUT');
});

test('操作不存在的用户 → 404 USER_NOT_FOUND', async (t) => {
  const { api } = await startServer(t);
  const adminToken = await adminLogin(api);

  const del = await api('/api/admin/users/nope', { method: 'DELETE', headers: authHeader(adminToken) });
  assert.strictEqual(del.status, 404);
  assert.strictEqual((await del.json()).code, 'USER_NOT_FOUND');

  const ban = await authed(api, adminToken, 'PATCH', '/api/admin/users/nope/ban', { banned: true });
  assert.strictEqual(ban.status, 404);
  assert.strictEqual((await ban.json()).code, 'USER_NOT_FOUND');
});

test('未登录访问管理端点 → 401', async (t) => {
  const { api } = await startServer(t);
  assert.strictEqual((await api('/api/admin/users')).status, 401);
  assert.strictEqual(
    (await api('/api/admin/users/abc/ban', {
      method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ banned: true }),
    })).status,
    401,
  );
});

test('普通未授权用户访问资源 B → 403', async (t) => {
  const { api } = await startServer(t);
  const { token } = await registerAndLogin(api, 'plainuser');
  const b = await api('/api/resource/b', { headers: authHeader(token) });
  assert.strictEqual(b.status, 403);
  assert.strictEqual((await b.json()).code, 'FORBIDDEN');
});
