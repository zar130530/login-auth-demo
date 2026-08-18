# 程序初始化：仅保留 admin，清除其余账号

## 操作结果
程序已初始化完成，**系统中仅剩 `admin` 一个账号**，其余账号（历史 `demo_user`、一批 `test*` / `smoke*` 测试账号共 14 个）全部清除。

## 改动清单
| 文件 | 改动 |
|------|------|
| `data/users.json` | 重置为仅含原 admin 记录（删除其余 14 个账号） |
| `server/store.js` | seed 移除 `demo_user` 自动创建；**仅幂等保证 admin 存在**（否则重启会重建 demo_user，违背"清除其余账号"） |
| `test/users.test.js` | 修正 2 处断言：seed 仅 admin；`stats.totalUsers` 由 `>=3` 改为 `>=2` 并新增 `totalUsers===1 / adminCount===1` 校验 |
| `server/index.js` | 启动日志去掉 demo_user 提示 |
| `README.md` | 测试账号表删除 demo_user 行；部署提示去掉 `DEMO_SEED_PASSWORD` |
| `public/index.html` | 登录提示改为"仅存在 admin，普通账号请注册" |
| `docs/plans/2026-08-17-login-auth-demo-design.md` | §7 seed 说明改为"仅 admin 一个账号" |

## 验证
- `node --test test/*.test.js` → **90/90 通过**（无回归）。
- 真实后端启动后：
  - `GET /api/admin/users` 仅返回 `[admin(admin)]` ✅
  - `demo_user` 登录 → `AUTH_FAILED`（已清除）✅
  - 新注册账号 → `user` 角色、无任何管理能力、不可访问资源 B（符合最小权限）✅

## 运行实例
初始化后的干净实例已在 **http://localhost:3000** 运行，可直接使用（admin / Admin@2026!）。

## 待确认
仓库尚未 git commit。是否提交并推送到 GitHub？
