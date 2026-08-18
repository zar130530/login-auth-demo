'use strict';

const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const { createApp } = require('../server/app.js');
const { createUserStore } = require('../server/store.js');

function tempFile() {
  return path.join(os.tmpdir(), `api-test-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
}

/** mock LLM：按用户名映射判定结果 */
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
  const { denyNames = [], apiKey = 'k' } = opts;
  const store = createUserStore(tempFile());
  const app = createApp({
    store,
    jwtSecret: 'test-secret',
    moderationConfig: { apiKey, baseUrl: 'http://llm.test', model: 'm', fetchImpl: mockLlm(denyNames) },
  });
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${server.address().port}`;
  t.after(() => new Promise((r) => server.close(r)));
  return { base, api: (p, opt) => fetch(base + p, opt) };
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

test('完整链路：注册→登录→me→资源A(200)→资源B(403)', async (t) => {
  const { api } = await startServer(t);
  const { reg, login, token } = await registerAndLogin(api, 'alice');

  assert.strictEqual(reg.status, 201);
  assert.strictEqual(login.status, 200);
  assert.ok(token);

  const me = await api('/api/me', { headers: authHeader(token) });
  assert.strictEqual(me.status, 200);
  assert.strictEqual((await me.json()).user.role, 'user');

  const a = await api('/api/resource/a', { headers: authHeader(token) });
  assert.strictEqual(a.status, 200);
  assert.ok(Array.isArray((await a.json()).announcements));

  const b = await api('/api/resource/b', { headers: authHeader(token) });
  assert.strictEqual(b.status, 403);
  assert.strictEqual((await b.json()).code, 'FORBIDDEN');
});

test('admin seed 账号可访问资源B', async (t) => {
  const { api } = await startServer(t);
  const login = await api('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: 'Admin@2026!' }),
  });
  assert.strictEqual(login.status, 200);
  const { token } = await login.json();

  const b = await api('/api/resource/b', { headers: authHeader(token) });
  assert.strictEqual(b.status, 200);
  const data = await b.json();
  assert.ok(Array.isArray(data.pendingReview) || Array.isArray(data.metrics));
});

test('未登录访问受保护资源返回 401', async (t) => {
  const { api } = await startServer(t);
  assert.strictEqual((await api('/api/me')).status, 401);
  assert.strictEqual((await api('/api/resource/a')).status, 401);
  assert.strictEqual((await api('/api/resource/b')).status, 401);
});

test('无效 token 返回 401', async (t) => {
  const { api } = await startServer(t);
  const r = await api('/api/me', { headers: { Authorization: 'Bearer not.a.real.token' } });
  assert.strictEqual(r.status, 401);
});

test('注册时强制 role=user，前端传 admin 也无效', async (t) => {
  const { api } = await startServer(t);
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'hacker', password: 'Passw0rd!', role: 'admin', nickname: '普通用户' }),
  });
  assert.strictEqual(reg.status, 201);
  const me = await api('/api/me', {
    headers: authHeader((await registerAndLogin(api, 'hacker2', 'Passw0rd!')).token),
  });
  // hacker2 也是 user
  assert.strictEqual((await me.json()).user.role, 'user');
});

test('禁止注册 ASCII 保留名（admin/system/root/Official）', async (t) => {
  const { api } = await startServer(t);
  for (const name of ['admin', 'SYSTEM', 'root', 'Official']) {
    const reg = await api('/api/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: name, password: 'Passw0rd!' }),
    });
    assert.strictEqual(reg.status, 400, `保留名 ${name} 应被拒绝`);
    assert.strictEqual((await reg.json()).code, 'USERNAME_RESERVED');
  }
});

test('中文用户名注册返回 USERNAME_INVALID_CHAR（ASCII-only 新规）', async (t) => {
  const { api } = await startServer(t);
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: '管理员', password: 'Passw0rd!' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'USERNAME_INVALID_CHAR');
});

test('注册带昵称后 /api/me 返回 user.nickname', async (t) => {
  const { api } = await startServer(t);
  const { reg, token } = await registerAndLogin(api, 'tom', 'Passw0rd!', '汤姆');
  assert.strictEqual(reg.status, 201);
  const me = await api('/api/me', { headers: authHeader(token) });
  assert.strictEqual(me.status, 200);
  const user = (await me.json()).user;
  assert.strictEqual(user.nickname, '汤姆');
});

test('注册昵称含敏感词返回 NICKNAME_VIOLATION', async (t) => {
  const { api } = await startServer(t);
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'nickuser1', password: 'Passw0rd!', nickname: '傻逼用户' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'NICKNAME_VIOLATION');
});

test('注册昵称超长返回 NICKNAME_TOO_LONG', async (t) => {
  const { api } = await startServer(t);
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'nickuser2', password: 'Passw0rd!', nickname: 'a'.repeat(21) }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'NICKNAME_TOO_LONG');
});

test('用户名过短注册返回 USERNAME_TOO_SHORT', async (t) => {
  const { api } = await startServer(t);
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'ab', password: 'Passw0rd!' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'USERNAME_TOO_SHORT');
});

test('用户名含中文注册返回 USERNAME_INVALID_CHAR', async (t) => {
  const { api } = await startServer(t);
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: '张三', password: 'Passw0rd!' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'USERNAME_INVALID_CHAR');
});

test('用户名重复注册返回 400', async (t) => {
  const { api } = await startServer(t);
  await registerAndLogin(api, 'bob');
  const reg2 = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'bob', password: 'Passw0rd!' }),
  });
  assert.strictEqual(reg2.status, 400);
  assert.strictEqual((await reg2.json()).code, 'USERNAME_TAKEN');
});

test('大小写不敏感查重：Alice 与 alice 视为重复', async (t) => {
  const { api } = await startServer(t);
  await registerAndLogin(api, 'Alice');
  const reg2 = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice', password: 'Passw0rd!' }),
  });
  assert.strictEqual(reg2.status, 400);
});

test('LLM 判定违规的用户名被拒绝注册', async (t) => {
  const { api } = await startServer(t, { denyNames: ['i_am_the_admin'] });
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'i_am_the_admin', password: 'Passw0rd!', nickname: '普通用户' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'USERNAME_VIOLATION');
});

test('规则层命中违规词直接拒绝（不消耗 LLM）', async (t) => {
  const { api } = await startServer(t);
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'fuckuser', password: 'Passw0rd!', nickname: '普通用户' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'USERNAME_VIOLATION');
});

test('LLM 不可用时降级放行 + 标记待复审', async (t) => {
  const { api } = await startServer(t, { apiKey: '' });
  const { reg, token } = await registerAndLogin(api, 'fallbackuser');
  assert.strictEqual(reg.status, 201);
  const me = await api('/api/me', { headers: authHeader(token) });
  assert.strictEqual((await me.json()).user.pendingReview, true);
});

test('admin 可查看待复审列表与系统统计', async (t) => {
  const { api } = await startServer(t, { apiKey: '' });
  // 注册一个待复审用户
  await registerAndLogin(api, 'pending1');
  // admin 登录
  const adminLogin = await api('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: 'Admin@2026!' }),
  });
  const adminToken = (await adminLogin.json()).token;

  const stats = await api('/api/resource/b', { headers: authHeader(adminToken) });
  assert.strictEqual(stats.status, 200);
  const data = await stats.json();
  assert.ok(data.pendingReview.length >= 1, '应包含待复审用户');
  assert.ok(typeof data.metrics.totalUsers === 'number');
});

test('admin 调试工具 /api/moderation/preview 实时返回判定结果', async (t) => {
  const { api } = await startServer(t, { denyNames: ['bad_name'] });
  const adminLogin = await api('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: 'Admin@2026!' }),
  });
  const adminToken = (await adminLogin.json()).token;

  const ok = await api('/api/moderation/preview?username=good_user', { headers: authHeader(adminToken) });
  assert.strictEqual(ok.status, 200);
  const okData = await ok.json();
  assert.strictEqual(okData.username, 'good_user');
  assert.ok(['allow', 'allow_pending', 'deny'].includes(okData.verdict));

  const bad = await api('/api/moderation/preview?username=bad_name', { headers: authHeader(adminToken) });
  assert.strictEqual(bad.status, 200);
  assert.strictEqual((await bad.json()).verdict, 'deny');
});

test('非 admin 访问 /api/moderation/preview 返回 403', async (t) => {
  const { api } = await startServer(t);
  const { token } = await registerAndLogin(api, 'norman');
  const r = await api('/api/moderation/preview?username=x', { headers: authHeader(token) });
  assert.strictEqual(r.status, 403);
});

test('登录密码错误返回 401', async (t) => {
  const { api } = await startServer(t);
  await registerAndLogin(api, 'carol');
  const bad = await api('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'carol', password: 'WrongPass!' }),
  });
  assert.strictEqual(bad.status, 401);
});

test('注册参数缺失返回 400', async (t) => {
  const { api } = await startServer(t);
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'onlyname' }),
  });
  assert.strictEqual(reg.status, 400);
});

test('昵称被 LLM 判定违规时拒绝注册（NICKNAME_VIOLATION, source=llm）', async (t) => {
  const { api } = await startServer(t, { denyNames: ['仿冒管理员'] });
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'nick_llm_1', password: 'Passw0rd!', nickname: '仿冒管理员' }),
  });
  assert.strictEqual(reg.status, 400);
  const data = await reg.json();
  assert.strictEqual(data.code, 'NICKNAME_VIOLATION');
  assert.strictEqual(data.source, 'llm');
});

test('昵称 LLM 不可用时降级放行 + 标记待复审', async (t) => {
  const { api } = await startServer(t, { apiKey: '' });
  const { reg, token } = await registerAndLogin(api, 'nick_fb', 'Passw0rd!', '疑似擦边昵称');
  assert.strictEqual(reg.status, 201);
  const me = await api('/api/me', { headers: authHeader(token) });
  assert.strictEqual((await me.json()).user.pendingReview, true);
});

test('上传 null 昵称注册成功（显式 null 允许：不识别为空昵称，不触发 LLM，不拒绝）', async (t) => {
  const { api } = await startServer(t, { denyNames: ['anything'] });
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'nick_null', password: 'Passw0rd!', nickname: null }),
  });
  assert.strictEqual(reg.status, 201);
  const u = (await reg.json()).user;
  assert.strictEqual(u.nickname, null, '显式 null 昵称应存储为 null');
});

test('不传昵称字段（undefined）注册返回 NICKNAME_REQUIRED（必填拒绝）', async (t) => {
  const { api } = await startServer(t, { denyNames: ['anything'] });
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'nick_missing', password: 'Passw0rd!' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'NICKNAME_REQUIRED');
});

test('空字符串昵称注册返回 NICKNAME_REQUIRED', async (t) => {
  const { api } = await startServer(t, { denyNames: ['anything'] });
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'nick_empty', password: 'Passw0rd!', nickname: '' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'NICKNAME_REQUIRED');
});

test('昵称为纯空白注册返回 NICKNAME_REQUIRED（必填）', async (t) => {
  const { api } = await startServer(t, { denyNames: ['anything'] });
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'nick_blank', password: 'Passw0rd!', nickname: '   ' }),
  });
  assert.strictEqual(reg.status, 400);
  assert.strictEqual((await reg.json()).code, 'NICKNAME_REQUIRED');
});

test('昵称含规则层敏感词的拒绝优先级高于 LLM（不消耗 LLM）', async (t) => {
  const { api } = await startServer(t, { denyNames: [] });
  const reg = await api('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'nick_rule_1', password: 'Passw0rd!', nickname: '傻逼用户' }),
  });
  assert.strictEqual(reg.status, 400);
  const data = await reg.json();
  assert.strictEqual(data.code, 'NICKNAME_VIOLATION');
  assert.strictEqual(data.source, 'rule');
});
