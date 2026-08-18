# 用户登录/授权 Demo

注册（含 LLM 用户名 + 昵称违规检测）→ 登录 → 基于角色的资源访问控制（资源 A 公告板 / 资源 B 管理面板）。

## 快速开始

```bash
# 1. 安装依赖
npm install

# 2. 配置环境变量（可选，不配置则 LLM 检测降级为规则层）
cp .env.example .env
# 编辑 .env 填入 LLM_API_KEY（OpenAI 兼容接口，默认 DeepSeek）

# 3. 启动
npm start
# 访问 http://localhost:3000
```

## 测试账号

| 账号 | 密码 | 角色 | 可访问资源 |
|------|------|------|-----------|
| `admin` | `Admin@2026!` | admin | 资源 A + 资源 B |

> 默认口令仅用于本地开发。**公网部署时务必通过环境变量 `ADMIN_SEED_PASSWORD` 覆盖**。初始化后系统中仅 `admin` 一个账号，其余普通账号通过注册入口创建（注册强制为 user 角色，无法自提为 admin）。
> 新注册用户默认为 `user` 角色，**仅可访问资源 A**，资源 B 按钮置灰且后端返回 403。

## 权限模型（RBAC 能力矩阵）

权限判定的**单一真实来源**是 `server/permissions.js` 的 `computeCapabilities(user)`，每个请求都依据**数据库最新用户记录**推导，绝不信任 JWT 里的角色快照，也绝不接受前端上报的能力声明。

```
注册 → role 强制为 user（服务端硬编码，前端传 admin 也无效）
       ↓
登录 → 签发 JWT（仅含 id/username/role 快照）
       ↓
每个受保护请求
  ├─ authRequired  校验 token 签名/有效期
  └─ accountRequired  回数据库读最新账号 → 覆盖 role、计算 capabilities
                      删除→401 ACCOUNT_NOT_FOUND / 封禁→403 ACCOUNT_BANNED（旧 token 立即失效）
       ↓
资源 A (GET /api/resource/a)        → 任意有效账号
资源 B (GET /api/resource/b)        → 能力 viewResourceB（admin 天然可见；非 admin 需 admin 显式授权）
管理端点 (/api/admin/*)             → 能力 manageUsers/grantResourceB/banUser/deleteUser（严格仅 admin）
```

**核心铁律**：

1. **可见 ≠ 可改**。资源 B 的"能否看见"（admin 天然可见 / 非 admin 需 `resourceBAccess` 授权）与"能否修改"彻底分离。管理能力（授权 / 封禁 / 删除用户）严格且仅 `admin` 角色持有。
2. **被授权的非 admin 用户只有「只读」权限**：可查看资源 B 管理面板，但任何写操作（授权 / 封禁 / 删除 / 调整权限）一律 403。授权字段 `resourceBAccess` 只影响可见性，永不授予管理能力。
3. **admin 账号受保护（纵深防御）**：路由层 `resolveTargetId` 拒绝自操（`CANNOT_TARGET_SELF`），store 层 `resolveManageTarget` 拒绝以 admin 为目标（`TARGET_IS_ADMIN`）。
4. **权限变更即时生效**：撤销授权 / 封禁 / 删除借助账号中间件读取数据库最新状态，对已签发的 token 立即生效，无需等待 token 过期。

**安全边界**：LLM 仅做用户名/昵称内容审核，其输出**绝不参与权限决策**。权限 100% 由服务端 `requireCapability` + `requireRole` 中间件强制。

## 用户名/昵称违规检测（两层流水线）

> 用户名与昵称共用同一套两层审核流水线（`server/moderation.js` 的 `runModeration`），违规语义一致，行为对齐。

1. **规则层**：归一化后匹配敏感词黑名单，命中即拒（零成本、确定性）
2. **LLM 层**：规则层未命中才调用 OpenAI 兼容接口，处理仿冒身份/变体辱骂/隐晦引流等语义级违规
3. **降级**：LLM 超时/出错 → 放行但标记 `pendingReview`，进入资源 B 的待复审列表

防 Prompt 注入：用户名/昵称均用定界符包裹标注为纯数据 + 反向判定（声称管理员身份本身判为违规）。

详见 [LLM 违规检测调试心得](docs/LLM违规检测调试心得.md)。

## API 端点

| 方法 | 路径 | 鉴权 | 说明 |
|------|------|------|------|
| POST | `/api/register` | 无 | 注册（用户名 + **昵称必填**且违规检测 + 保留名/重复校验） |
| POST | `/api/login` | 无 | 登录，返回 JWT |
| GET | `/api/me` | Bearer | 当前用户信息 |
| GET | `/api/resource/a` | Bearer | 社区公告板（任意有效账号） |
| GET | `/api/resource/b` | Bearer + `viewResourceB` | 管理面板（admin 可见 / 被授权非 admin 只读） |
| GET | `/api/admin/users` | Bearer + `manageUsers` | 用户清单（仅 admin） |
| PATCH | `/api/admin/users/:id/access` | Bearer + `grantResourceB` | 授权 / 撤销资源 B 只读访问（`{granted:boolean}`） |
| PATCH | `/api/admin/users/:id/ban` | Bearer + `banUser` | 封禁 / 解封用户（`{banned:boolean}`，旧 token 立即失效） |
| DELETE | `/api/admin/users/:id` | Bearer + `deleteUser` | 删除用户（不可恢复，admin 自身受保护） |
| GET | `/api/moderation/preview` | Bearer + admin | 管理员调试：实时查看用户名 LLM 违规判定（`?username=`） |

## 测试

```bash
npm test   # 90 个测试（node:test）
           #   - store / auth / moderation / API 集成（app.test.js, users.test.js, auth.test.js）
           #   - 权限专项：能力矩阵、只读越权拦截、撤销/封禁/删除即时生效、admin 目标与自操防护、404/400/401 边界（permissions.test.js）
```

## 部署到 Render

仓库根目录已内置 `render.yaml`，可一键部署：

1. 将代码推送到 GitHub 仓库
2. 在 [render.com](https://render.com) 创建 **Web Service** → 连接该 GitHub 仓库
3. 选择 **「Use render.yaml」**（自动套用 Build/Start 命令与区域/ plan），或手动填写：
   - Build Command: `npm install`
   - Start Command: `npm start`
   - Runtime: Node / Plan: Free / Branch: main
4. 环境变量（控制台填写，render.yaml 已预置骨架）：
   - 必填：`NODE_ENV=production`、`JWT_SECRET`（render.yaml 设为自动生成并持久保存）、`ADMIN_SEED_PASSWORD`（建议设为强口令，留空则用默认 `Admin@2026!`）
   - 选填：`LLM_API_KEY`（DeepSeek/OpenAI 兼容 Key，留空则用户名审核降级为规则层+待复审）、`LLM_BASE_URL`、`LLM_MODEL`
5. 部署完成后获得公网 URL（如 `https://login-auth-demo.onrender.com`）

> 初始化后系统仅 `admin` 一个账号（无 demo_user）；`data/` 不入库，Render 首次启动由 seed 自动重建 admin。
> 生产环境（`NODE_ENV=production`）未配置 `JWT_SECRET` 将拒绝启动。

**已知限制**：Render 免费层文件系统非持久，服务重启会丢失新注册用户（seed 账号自动重建保底）；免费层闲置 15 分钟后休眠，首次访问冷启动约 30-60 秒。

## 安全加固

经软件工坊安全官审计（OWASP Top 10 + STRIDE），已修复以下项：
- seed 口令改环境变量，不再硬编码/打印明文
- 前端所有动态内容转义，防存储型 XSS（LLM 输出按不可信数据处理）
- 生产环境强制校验 JWT_SECRET
- 登录/注册速率限制（每 IP 每分钟 10 次）
- 登录时序侧信道抹平（假 bcrypt 比较）
- JWT verify 固定 algorithms: HS256

完整审计报告见 `deliverables/gstack/security-audit-auth-2026-08-17.md`。

## 项目结构

```
├── server/
│   ├── index.js        # 入口
│   ├── app.js          # Express 路由 + 中间件
│   ├── store.js        # 用户存储（JSON 持久化 + seed + 保留名/查重 + 管理写操作）
│   ├── auth.js         # bcrypt + JWT + 鉴权中间件（accountRequired / requireCapability）
│   ├── permissions.js  # RBAC 能力矩阵（computeCapabilities，权限判定单一真实来源）
│   └── moderation.js   # LLM 违规检测（规则层 + LLM 层 + 降级）
├── public/
│   ├── index.html      # 单页应用
│   ├── app.js          # 前端逻辑（角色徽章、资源B可见性 + 只读用户不渲染操作控件）
│   └── style.css
├── test/               # node:test 测试套件
└── docs/
    ├── 提示词文档.md
    ├── plans/2026-08-17-login-auth-demo-design.md
    └── LLM违规检测调试心得.md
```

## 技术栈

Node.js + Express + bcryptjs + jsonwebtoken + 原生 node:test，零前端框架依赖。
