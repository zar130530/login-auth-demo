'use strict';

const test = require('node:test');
const assert = require('node:assert');

const {
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
} = require('../server/auth.js');

test('hashPassword 生成 bcrypt 哈希且不包含明文', async () => {
  const hash = await hashPassword('Secret123!');
  assert.ok(hash.startsWith('$2'), '应为 bcrypt 格式哈希');
  assert.ok(!hash.includes('Secret123!'));
});

test('verifyPassword 正确密码返回 true，错误密码返回 false', async () => {
  const hash = await hashPassword('Secret123!');
  assert.strictEqual(await verifyPassword('Secret123!', hash), true);
  assert.strictEqual(await verifyPassword('WrongPass!', hash), false);
});

test('signToken/verifyToken 正常往返携带 username 与 role', () => {
  const token = signToken({ id: 'u1', username: 'alice', role: 'user' }, 'test-secret');
  const payload = verifyToken(token, 'test-secret');
  assert.strictEqual(payload.username, 'alice');
  assert.strictEqual(payload.role, 'user');
  assert.strictEqual(payload.id, 'u1');
});

test('verifyToken 拒绝篡改的 token', () => {
  const token = signToken({ id: 'u1', username: 'alice', role: 'user' }, 'test-secret');
  const tampered = token.slice(0, -4) + (token.endsWith('aaaa') ? 'bbbb' : 'aaaa');
  assert.throws(() => verifyToken(tampered, 'test-secret'));
});

test('verifyToken 拒绝用错误密钥签发的 token', () => {
  const token = signToken({ id: 'u1', username: 'alice', role: 'user' }, 'other-secret');
  assert.throws(() => verifyToken(token, 'test-secret'));
});

test('signToken 签发的 token payload 不含 nickname 字段', () => {
  const token = signToken({ id: 'u1', username: 'alice', role: 'user' }, 'test-secret');
  const payload = verifyToken(token, 'test-secret');
  assert.strictEqual(payload.nickname, undefined);
});
