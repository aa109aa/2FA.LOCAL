# 2FA.LOCAL PHP 8.2 后端 API 文档与宝塔部署指南

零第三方依赖的 **PHP 8.2** 后端 REST API，完整对应网页版 `index.html` 的所有核心能力（TOTP / Steam Guard / HOTP、多编码自动识别、`otpauth://` 解析与构建、批量生成、纯 PHP SVG 二维码导出），无需 Composer 或 `gd`/`imagick` 扩展。服务端无状态，不写入或保留用户密钥；网页端保存功能仅使用浏览器 LocalStorage。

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
│   ├── config.php     # 时区与 CORS 配置
│   ├── OtpEngine.php  # TOTP / Steam / HOTP 与 URI 核心引擎
│   └── QrCode.php     # 纯 PHP SVG 二维码生成器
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
3. 确保站点目录权限为 `755`，所有者为 `www`（宝塔默认即 `www`）。服务端不需要可写数据目录。

### 3. 配置伪静态与敏感目录保护（Nginx 必配）
打开宝塔站点 **设置 → 伪静态**，填入以下规则并保存：

```nginx
# 禁止外网直接访问源码文件
location ~ ^/src/ {
    deny all;
    return 403;
}

# 将所有不存在的静态路径（含 /api/*）转发给 index.php
location / {
    try_files $uri $uri/ /index.php?$query_string;
}
```

> **提示**：即使暂未配置伪静态，也可以直接通过 `/index.php/api/health` 或 `/api.php?route=/api/health` 访问全部接口。

### 4. 配置 HTTPS（推荐）
站点设置 → **SSL** 申请 Let's Encrypt 免费证书并开启「强制 HTTPS」。API 对公众开放，不需要 API Key 或其他请求头鉴权。

---

## 接口列表

### 1. 健康检查
- `GET /api/health`

### 2. 单条生成 2FA 验证码
- `POST /api/otp/generate` 或 `GET /api/otp/generate`
- 参数：`secret` 或 `uri`（必填）、`type`（`totp`|`steam`|`hotp`）、`encoding`（`auto`|`base32`|`base64`|`hex`）、`algorithm`（`SHA-1`|`SHA-256`|`SHA-512`）、`digits`（`6`|`7`|`8`）、`period`（默认 `30`）、`counter`（HOTP）、`issuer`（默认当前日期 `YYYY-MM-DD`）、`account`

```bash
curl -X POST https://your-domain.com/api/otp/generate \
  -H "Content-Type: application/json" \
  -d '{"secret":"JBSWY3DPEHPK3PXP","type":"totp"}'
```

### 3. 解析密钥 / `otpauth://`
- `POST /api/otp/parse`
- Body：`{"input": "otpauth://..."}` 或 `{"input": "JBSWY3DPEHPK3PXP"}`

### 4. 批量生成
- `POST /api/otp/batch`
- Body：`{"text": "GitHub|JBSWY3DPEHPK3PXP\nSteam:cnOgv/KdpLoP6Nbh0GMkXkPXALQ="}` 或 `{"items": [...]}`

### 5. 导出二维码（纯 PHP SVG）
- `GET /api/qr?secret=JBSWY3DPEHPK3PXP&format=svg` 或 `POST /api/qr`
- `format=svg` 返回 `image/svg+xml`；默认返回 `{ ok, otpauthUri, svg }`。

### 6. 数据保留说明
所有 API 请求均为无状态处理。服务器只在请求期间计算结果，不建立密钥库、不写入用户密钥，也不提供 `/api/secrets` 管理接口。需要保存的条目由浏览器端 LocalStorage 管理。
