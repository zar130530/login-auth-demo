'use strict';

/**
 * 服务入口：加载环境变量 → 创建应用 → 监听端口。
 */

require('dotenv').config();

const { createApp } = require('./app');
const { createUserStore } = require('./store');
const path = require('node:path');

const PORT = process.env.PORT || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(process.cwd(), 'data', 'users.json');

// [安全 F-3] 生产环境强制配置 JWT_SECRET，否则拒绝启动
const isProd = process.env.NODE_ENV === 'production';
if (isProd && !process.env.JWT_SECRET) {
  console.error('[FATAL] 生产环境必须配置 JWT_SECRET 环境变量');
  process.exit(1);
}
if (!process.env.JWT_SECRET) {
  console.warn('[WARN] 未配置 JWT_SECRET，使用进程级随机密钥（重启后 token 失效，仅限本地开发）');
}

const store = createUserStore(DATA_FILE);
const app = createApp({
  store,
  jwtSecret: process.env.JWT_SECRET,
  moderationConfig: {
    apiKey: process.env.LLM_API_KEY || '',
    baseUrl: process.env.LLM_BASE_URL || 'https://api.deepseek.com',
    model: process.env.LLM_MODEL || 'deepseek-chat',
  },
});

// [安全 F-11] 生产环境关闭错误堆栈回显
if (isProd) app.set('env', 'production');

app.listen(PORT, async () => {
  await store.load(); // 预热 seed
  console.log(`[login-auth-demo] 服务已启动: http://localhost:${PORT}`);
  // [安全 F-1] 不再打印明文口令；仅在本地开发提示账号名
  console.log(`  初始账号: admin (资源B管理权限) — 口令见 .env 或部署平台环境变量；其余账号由注册流程产生`);
  if (!process.env.LLM_API_KEY) {
    console.log(`  ⚠ 未配置 LLM_API_KEY，用户名违规检测将降级为规则层 + 待复审`);
  }
});
