# 昵称接入 LLM 语义级审核 Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** 让注册时的昵称（nickname）与用户名（username）一样，经过「规则层 + LLM 语义层 + 降级」两层审核流水线，而非仅做规则层敏感词检测。

**Architecture:** 将 `server/moderation.js` 中 `checkUsername` 的核心流水线抽取为通用内部函数 `runModeration(text, config)`，并导出 `checkUsername` 与新增的 `checkNickname` 两个语义化封装（共用同一套规则层+LLM+降级逻辑，行为一致）。注册路由 `server/app.js` 在现有「用户名审核」之后、落库之前，对非空昵称追加一次 `checkNickname` 审核，合并二者的 `deny`/`allow_pending` 结论。前端「注册中」提示同步更新措辞，错误展示逻辑本就可复用（按 `code` 显示 `error`）。新增/调整测试覆盖昵称的 LLM 判定、降级、超长、空值等分支。

**Tech Stack:** Node.js + Express + node:test（原生测试）；DeepSeek OpenAI 兼容接口（已通过 .env 接入）。

**安全边界（不可逾越）：** LLM 输出仅做内容审核，绝不参与角色/权限决策；昵称审核被拒只影响"能否注册"，不影响任何权限；降级放行仍强制 `role='user'`。

---

### Task 1: moderation.js 抽取通用审核流水线并导出 checkNickname

**Files:**
- Modify: `server/moderation.js:110-191`（重命名 `checkUsername` 内部逻辑为 `runModeration`，保留导出兼容）

**Step 1: 改写 moderation.js，使审核逻辑通用化**

把现有 `checkUsername` 函数体原样保留为内部函数 `runModeration(text, config)`（首行规则层调用、LLM 调用、降级三块逻辑不变）。然后：

```js
async function runModeration(text, config = {}) {
  // 原 checkUsername 全部逻辑（规则层 → LLM 层 → 降级）原样保留
  // 仅把参数名 username 改为 text
}

/** 用户名审核（保持原有导出名与行为，向后兼容测试与 preview 接口） */
async function checkUsername(username, config = {}) {
  return runModeration(username, config);
}

/** 昵称审核：复用同一套两层流水线（规则层 + LLM + 降级） */
async function checkNickname(nickname, config = {}) {
  return runModeration(nickname, config);
}
```

更新 `module.exports`：
```js
module.exports = {
  RULE_BLOCKLIST,
  checkRuleLayer,
  checkUsername,
  checkNickname,
  runModeration,
  buildSystemPrompt,
  buildUserPrompt,
  parseVerdict,
};
```

**Step 2: 运行现有 moderation 测试，确保未破坏**
Run: `node --test test/moderation.test.js`
Expected: PASS（checkUsername 行为不变）

---

### Task 2: app.js 注册路由对昵称追加 LLM 审核

**Files:**
- Modify: `server/app.js:99-122`（昵称校验后追加 checkNickname；合并审核结论）

**Step 1: 在路由顶部引入 checkNickname**
```js
const { checkUsername, checkNickname } = require('./moderation');
```

**Step 2: 调整注册流程（替换原步骤 3 注释与步骤 4 之后追加昵称审核）**

原第 99-103 行（昵称仅规则层）保持不变，作为即时同步校验；在第 106 行 `checkUsername` 之后、第 114 行 `store.create` 之前，插入昵称 LLM 审核：

```js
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
```

**Step 3: 合并 pendingReview 标记**
修改第 120 行 `pendingReview`：
```js
        pendingReview:
          moderation.pendingReview === true ||
          (nicknameModeration && nicknameModeration.pendingReview === true),
```
并在返回体中补充昵称审核信息（可选，便于前端提示）：
```js
        moderation: {
          username: { verdict: moderation.verdict, reason: moderation.reason },
          nickname: nicknameModeration
            ? { verdict: nicknameModeration.verdict, reason: nicknameModeration.reason }
            : null,
        },
```

**Step 4: 运行现有 app 测试，确保未破坏**
Run: `node --test test/app.test.js`
Expected: PASS（昵称含敏感词仍返回 NICKNAME_VIOLATION；带昵称注册仍 201）

---

### Task 3: 补充昵称 LLM 审核测试

**Files:**
- Modify: `test/app.test.js`（新增 3 个测试用例）

**Step 1: 追加测试（mockLlm 已按 <<<name>>> 解析，对 username/nickname 一视同仁）**

```js
test('昵称被 LLM 判定违规时拒绝注册（NICKNAME_VIOLATION）', async (t) => {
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

test('空昵称不触发 LLM 审核，正常注册', async (t) => {
  const { api } = await startServer(t, { denyNames: ['anything'] });
  const { reg } = await registerAndLogin(api, 'nick_empty', 'Passw0rd!', '');
  assert.strictEqual(reg.status, 201);
});
```

**Step 2: 运行测试**
Run: `node --test test/app.test.js`
Expected: 全部 PASS，含新增 3 例

---

### Task 4: 前端提示措辞同步

**Files:**
- Modify: `public/app.js:135`（"注册中（LLM 审核用户名）" → "注册中（LLM 审核用户名与昵称）"）

**Step 1: 更新注册中提示文案**
```js
  showAuthMsg('注册中（LLM 审核用户名与昵称）...', 'success');
```
错误展示逻辑（第 144-148 行）已按 `data.error`/`data.category` 显示，昵称违规复用 `NICKNAME_VIOLATION` 即可，无需改动。

---

### Task 5: 文档与重启验证

**Files:**
- Modify: `README.md`（"用户名违规检测"相关描述补充昵称；权限模型/API 表可选补充）
- Modify: `docs/LLM违规检测调试心得.md`（问题 4 注释补充昵称亦走两层流水线）

**Step 1: 更新 README 与心得文档对应段落**

**Step 2: 重启服务并端到端验证**
1. 释放 3000 端口（taskkill /F /PID <占用pid>）
2. `npm start` 后台重启
3. 验证：
   - 首页 HTTP 200
   - 注册昵称=`管理员小张`、用户名正常 → 预期 400 `NICKNAME_VIOLATION` source=llm
   - 注册昵称=`正常昵称`、用户名正常 → 预期 201
   - `npm test` 全绿（63+ 例）

---

## 设计要点 / 取舍

- **复用而非复制**：昵称与用户名违规语义一致，共用 `runModeration` 避免两套逻辑漂移（DRY）。
- **规则层双闸**：`validateNickname`（store，同步）保留作即时反馈；`checkNickname` 内部再次规则层命中也可直接 deny（与用户名一致），不浪费 LLM。
- **降级安全**：昵称 LLM 不可用时 `allow_pending` 放行但标记待复审；该用户仍强制 `user` 角色，无法越权——与用户名降级同理。
- **空昵称短路**：空/未传昵称不调用 LLM，避免无谓 token 消耗。
