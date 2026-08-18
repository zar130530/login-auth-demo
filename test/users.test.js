'use strict';

const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const os = require('node:os');
const fs = require('node:fs');

const {
  normalizeUsername,
  isReservedName,
  validateUsername,
  validateNickname,
  createUserStore,
} = require('../server/store.js');

function tempFile() {
  return path.join(os.tmpdir(), `users-test-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
}

test('normalizeUsername 转小写并去除首尾空格', () => {
  assert.strictEqual(normalizeUsername('  Zhang San '), 'zhang san');
});

test('normalizeUsername 将全角字母数字转为半角', () => {
  assert.strictEqual(normalizeUsername('ＡＤＭＩＮ'), 'admin');
});

test('normalizeUsername 将全角空格转为半角空格', () => {
  assert.strictEqual(normalizeUsername('ａｄｍｉｎ'), 'admin');
});

test('isReservedName 拒绝 ASCII 权限相关保留名（大小写/全角变体）', () => {
  for (const name of ['admin', 'Admin', 'ADMIN', 'Ａｄｍｉｎ', 'administrator', 'SYSTEM',
    'system', 'root', 'superuser', 'moderator', 'official', 'support', 'staff', 'operator',
    'webmaster', 'owner']) {
    assert.strictEqual(isReservedName(name), true, `应拒绝保留名: ${name}`);
  }
});

test('isReservedName 不拒绝普通用户名', () => {
  for (const name of ['zhangsan', 'tom_2026', 'hello world', 'neo']) {
    assert.strictEqual(isReservedName(name), false, `不应拒绝: ${name}`);
  }
});

test('validateUsername 非字符串返回 INVALID_INPUT', () => {
  const r = validateUsername(123);
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'INVALID_INPUT');
});

test('validateUsername 过短返回 USERNAME_TOO_SHORT', () => {
  const r = validateUsername('ab');
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'USERNAME_TOO_SHORT');
});

test('validateUsername 超长返回 USERNAME_TOO_LONG', () => {
  const r = validateUsername('a'.repeat(21));
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'USERNAME_TOO_LONG');
});

test('validateUsername 中文返回 USERNAME_INVALID_CHAR', () => {
  const r = validateUsername('张三');
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'USERNAME_INVALID_CHAR');
});

test('validateUsername 含空格返回 USERNAME_INVALID_CHAR', () => {
  const r = validateUsername('bad name');
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'USERNAME_INVALID_CHAR');
});

test('validateUsername 含非法字符返回 USERNAME_INVALID_CHAR', () => {
  const r = validateUsername('bad<>name');
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'USERNAME_INVALID_CHAR');
});

test('validateUsername 保留名返回 USERNAME_RESERVED', () => {
  const r = validateUsername('admin');
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'USERNAME_RESERVED');
});

test('validateUsername 合法用户名返回 ok', () => {
  const r = validateUsername('alice_01');
  assert.strictEqual(r.ok, true);
});

test('validateNickname: undefined 必填拒绝；null 允许；空字符串/纯空白 拒绝', () => {
  assert.strictEqual(validateNickname(undefined).ok, false);
  assert.strictEqual(validateNickname(undefined).code, 'NICKNAME_REQUIRED');
  assert.strictEqual(validateNickname(null).ok, true);
  assert.strictEqual(validateNickname('').code, 'NICKNAME_REQUIRED');
  assert.strictEqual(validateNickname('   ').code, 'NICKNAME_REQUIRED');
});

test('validateNickname 正常昵称通过', () => {
  assert.strictEqual(validateNickname('正常昵称').ok, true);
});

test('validateNickname 命中敏感词返回 NICKNAME_VIOLATION', () => {
  const r = validateNickname('傻逼');
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'NICKNAME_VIOLATION');
});

test('validateNickname 超长返回 NICKNAME_TOO_LONG', () => {
  const r = validateNickname('a'.repeat(21));
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.code, 'NICKNAME_TOO_LONG');
});

test('createUserStore seed 仅写入 admin（初始化后系统唯一账号），admin 角色为 admin', async () => {
  const store = createUserStore(tempFile());
  await store.load();
  const admin = await store.findByUsername('admin');
  assert.ok(admin, 'seed 应包含 admin');
  assert.strictEqual(admin.role, 'admin');
  assert.strictEqual(admin.username, 'admin');
  // 初始化后不应自动创建任何普通账号（demo_user 等），其余账号由注册流程产生
  const stats = await store.stats();
  assert.strictEqual(stats.totalUsers, 1, '初始化后系统应只有 admin 一个账号');
  assert.strictEqual(stats.adminCount, 1);
});

test('create 拒绝重复用户名（大小写不敏感）', async () => {
  const store = createUserStore(tempFile());
  await store.load();
  const first = await store.create({ username: 'ZhangSan', password: 'Passw0rd!', role: 'user' });
  assert.ok(first.id);
  await assert.rejects(
    () => store.create({ username: 'zhangsan', password: 'Passw0rd!', role: 'user' }),
    /已存在|exists|duplicate/i,
  );
});

test('create 拒绝保留名', async () => {
  const store = createUserStore(tempFile());
  await store.load();
  await assert.rejects(
    () => store.create({ username: 'System', password: 'Passw0rd!', role: 'user' }),
    /保留|reserved/i,
  );
});

test('create 强制 role 为 user，忽略调用方传入的 role', async () => {
  const store = createUserStore(tempFile());
  await store.load();
  const u = await store.create({ username: 'hacker', password: 'Passw0rd!', role: 'admin' });
  assert.strictEqual(u.role, 'user', '注册用户角色必须强制为 user');
});

test('create 持久化到 JSON 文件并可重新加载', async () => {
  const file = tempFile();
  const store = createUserStore(file);
  await store.load();
  await store.create({ username: 'persist_me', password: 'Passw0rd!', role: 'user' });
  const store2 = createUserStore(file);
  await store2.load();
  const u = await store2.findByUsername('persist_me');
  assert.ok(u, '重新加载后应能找到已持久化用户');
  assert.strictEqual(u.role, 'user');
});

test('listPendingReview 与 stats 返回待复审与统计信息', async () => {
  const store = createUserStore(tempFile());
  await store.load();
  await store.create({
    username: 'pending_guy', password: 'Passw0rd!', role: 'user',
    pendingReview: true, moderation: { verdict: 'allow', source: 'fallback' },
  });
  const pending = await store.listPendingReview();
  assert.strictEqual(pending.length, 1);
  assert.strictEqual(pending[0].username, 'pending_guy');
  const stats = await store.stats();
  assert.ok(stats.totalUsers >= 2, `总用户数应>=2（seed1+新增1），实际 ${stats.totalUsers}`);
  assert.ok(Array.isArray(stats.recentRegistrations));
});
