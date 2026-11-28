# 2FA.LOCAL PHP 8.2 后端 API 文档与宝塔部署指南

零第三方依赖的 **PHP 8.2** 后端 REST API，完整对应网页版 `index.html` 的所有核心能力（TOTP / Steam Guard / HOTP、多编码自动识别、`otpauth://` 解析与构建、批量生成、纯 PHP SVG 二维码导出、本地 JSON 持久化管理），无需 Composer 或 `gd`/`imagick` 扩展。

---

## 目录结构

```text
/www/wwwroot/2fa/
├── index.php          # API 主入口（同时访问 / 会输出 index.html）
├── api.php            # index.php 别名入口（兼容 /api.php?route=...）
├── index.html           # 前端网页版
├── api-docs.html      # 前端 API 文档说明页
├── favicon.svg        # 网站图标（蓝紫渐变锁形图标）
├── tailwind.css       # 本地样式
├── fonts.css          # 本地字体
├── qrcode.min.js      # 前端本地二维码库
├── .htaccess          # Apache 伪静态与目录保护
├── src/
│   ├── config.php     # 时区、API Key 鉴权、存储路径配置
│   ├── OtpEngine.php  # TOTP / Steam / HOTP 与 URI 核心引擎
│   ├── QrCode.php     # 纯 PHP SVG 二维码生成器
│   └── SecretStore.php# 带文件锁的 JSON 持久化存储
└── data/
    └── secrets.json   # 首次保存密钥时自动生成
```

---

## 宝塔面板部署步骤（PHP 8.2）

### 1. 安装 PHP 8.2
宝塔面板 → **软件商店** → 安装 **PHP-8.2**（无需安装额外扩展，内置 `hash`、`json`、`pcre` 即可）。

### 2. 上传项目并创建站点
1. 将 `/share/2FA` 内全部文件上传到站点目录（例如 `/www/wwwroot/2fa`）。
2. 宝塔面板 → **网站 → 添加站点**：
   - **域名**：填写你的域名
   - **根目录**：`/www/wwwroot/2fa`
   - **PHP 版本**：选择 **PHP-8.2**
3. 确保站点目录及 `data/` 目录权限为 `755`，所有者为 `www`（宝塔默认即 `www`）。

### 3. 配置伪静态与敏感目录保护（Nginx 必配）
打开宝塔站点 **设置 → 伪静态**，填入以下规则并保存：

```nginx
# 禁止外网直接访问源码与数据文件
location ~ ^/(src|data)/ {
    deny all;
    return 403;
}

# 将所有不存在的静态路径（含 /api/*）转发给 index.php
location / {
    try_files $uri $uri/ /index.php?$query_string;
}
```

> **提示**：即使暂未配置伪静态，也可以直接通过 `/index.php/api/health` 或 `/api.php?route=/api/health` 访问全部接口。

### 4. 配置 API Key 与 HTTPS（推荐）
1. 编辑 `src/config.php`，将 `'api_key'` 改为随机强密码（例如 `'your-secret-token'`），防止公网未经授权读写密钥。
2. 站点设置 → **SSL** 申请 Let's Encrypt 免费证书并开启「强制 HTTPS」。

---

## 接口列表

> 若在 `src/config.php` 配置了 `api_key`，所有 `/api/*` 请求需携带请求头 `X-API-Key: <你的密钥>` 或 `Authorization: Bearer <你的密钥>`。

### 1. 健康检查
- `GET /api/health`

### 2. 单条生成 2FA 验证码
- `POST /api/otp/generate` 或 `GET /api/otp/generate`
- 参数：`secret` 或 `uri`（必填）、`type`（`totp`|`steam`|`hotp`）、`encoding`（`auto`|`base32`|`base64`|`hex`）、`algorithm`（`SHA-1`|`SHA-256`|`SHA-512`）、`digits`（`6`|`7`|`8`）、`period`（默认 `30`）、`counter`（HOTP）、`issuer`（默认当前日期 `YYYY-MM-DD`）、`account`、`autoSave`（`true`/`false`）

```bash
curl -X POST https://your-domain.com/api/otp/generate \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-secret-token" \
  -d '{"secret":"JBSWY3DPEHPK3PXP","type":"totp","autoSave":true}'
```

### 3. 解析密钥 / `otpauth://`
- `POST /api/otp/parse`
- Body：`{"input": "otpauth://..."}` 或 `{"input": "JBSWY3DPEHPK3PXP"}`

### 4. 批量生成
- `POST /api/otp/batch`
- Body：`{"text": "GitHub|JBSWY3DPEHPK3PXP\nSteam:cnOgv/KdpLoP6Nbh0GMkXkPXALQ=", "autoSave": true}` 或 `{"items": [...]}`

### 5. 导出二维码（纯 PHP SVG）
- `GET /api/qr?secret=JBSWY3DPEHPK3PXP&format=svg` 或 `POST /api/qr`
- `format=svg` 返回 `image/svg+xml`；默认返回 `{ ok, otpauthUri, svg }`。

### 6. 已保存密钥管理（`data/secrets.json`）
- `GET /api/secrets?q=关键词&includeCodes=true&reveal=false`
- `POST /api/secrets`
- `GET /api/secrets/{id}/code`
- `PATCH /api/secrets/{id}`（更新 `label` 或 `counter`）
- `POST /api/secrets/{id}/next`（HOTP 计数器 `+1`）
- `DELETE /api/secrets/{id}`
- `DELETE /api/secrets?confirm=true`
