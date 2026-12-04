# Proton API 代理（独立单文件版）

把上游 [ProtonVPN-Next-WEB](https://github.com/SMH01-MOD-NEXT/ProtonVPN-Next-WEB)
的 `proxy/` 提取成三个可直接复制粘贴的单文件：一个是代理本身，三个是
不同托管的入口。代理只做一件事：把请求转发给 Proton API，并补上浏览器
需要的 CORS 头。

**这个代理是干什么的**：apiserver 的 Proton 客户端平时直连
`https://vpn-api.proton.me`，只有**访客登录**走代理，目的是绕过机房 IP
触发的 Proton 人机验证。代理本身不存任何 Proton 凭据，只转发请求、加
CORS 头；配额门在独立部署下是不启用的（和上游独立部署行为一致），但签
名 cookie 仍会发。

## 托管选择（2026-12-04 更新）

| 部署 | 定位 | 备注 |
| --- | --- | --- |
| **Vercel**（`vercel/`） | **首选** | 免费层即可，无需环境变量 |
| **Cloudflare Worker**（`worker.js`） | 备用 | Deno 停服后耐用的第二选择；但 Proton 对 Cloudflare 出口限流更严，更容易触发人机验证，只当备用 |
| **Deno Deploy**（`deno.ts`） | **仅过渡** | Deno 已宣布加入 Cloudflare，Deno Deploy 再运行 6 个月后关闭（约 2027 年 4 月，未公布确切日期）；**新部署不要选它，已有部署需在 2027 年 3 月前迁走**。死的是托管服务，Deno 运行时本身继续维护到约 2027 年 10 月 |

## 文件

```
deno.ts              # Deno Deploy 单文件（ESM，直接粘贴为入口）
vercel/
  api/index.js       # Vercel Serverless 单文件（CommonJS，无需 package.json）
  vercel.json        # rewrites：/api/(.*) -> /api?__path=/$1
worker.js            # Cloudflare Worker 单文件（ESM）
wrangler.toml        # name 占位 proton-proxy，main 指向 worker.js
README.md
LICENSE              # GPLv3（原样复制上游）
```

三个文件共享同一份内联核心（`core.js` + `quota.js` + `identity.js` +
`limits.js`，见“同步修改”一节），只有入口不同。

## 部署：Vercel（首选）

1. 把 `vercel/` 目录推到一个 Git 仓库，连上 Vercel；或把整个 `vercel/`
   目录拖进 Vercel 面板新建项目。
2. `vercel.json` 已含 rewrites，不用再配；无需环境变量。
3. 部署完得到 `https://<项目>.vercel.app`。

## 部署：Cloudflare Worker（备用）

1. `wrangler.toml` 里的 `name = "proton-proxy"` 改成自己的项目名
   （占位而已，不改也能用，但会跟别人的撞名）。
2. 命令行：`npx wrangler deploy`（在放着 `worker.js` 和
   `wrangler.toml` 的目录里跑）；或在 Cloudflare 面板新建 Worker，
   把 `worker.js` 的内容粘贴进去。
3. 部署完得到 `https://<项目>.<子域>.workers.dev`。

Worker 不需要 `__path`：它直接路由所有路径。

## 部署：Deno Deploy（仅过渡，见上表）

1. 在 Deno Deploy 建项目，把 `deno.ts` 的内容粘贴为入口文件部署；
   或用 `deployctl` 推。
2. 免费层即可；无需任何密钥。

**2027 年 3 月前把 Deno 上的部署迁到 Vercel 或 Worker。**

## 验证

部署完跑两条命令（`<你的域名>` 换成实际地址）：

```bash
curl -s -H 'Origin: https://protonnext.qzz.io' <你的域名>/__proxy/health
curl -i -X OPTIONS -H 'Origin: https://protonnext.qzz.io' \
  -H 'Access-Control-Request-Method: POST' \
  <你的域名>/vpn/v2/logicals
```

健康接口应返回 `build` 为 `2026-12-04-proton-proxy-standalone`，预检
应回 204 且带 `access-control-allow-origin`。

**Vercel 的第二条命令路径不同**：Vercel 挂载在 `/api` 下，调
`<你的域名>/api/vpn/v2/logicals`；Deno 和 Worker 直接调
`<你的域名>/vpn/v2/logicals`。

## `/api` 后缀的坑（部署完切地址时最容易错）

- **Deno / Worker：填裸根域名，不带 `/api`**，如
  `https://<project>.deno.dev`。独立部署不剥前缀，apiserver 是
  baseURL + endpoint 直接拼接，加了 `/api` 会把
  `/api/auth/v4/sessions` 原样转发给 `vpn-api.proton.me`，上游 404。
- **Vercel：保留 `/api`**，如 `https://<项目>.vercel.app/api`，
  因为 `vercel.json` 的 rewrite 把 `/api/<路径>` 转成
  `/api?__path=/<路径>` 再交给函数。
- 切地址的位置：apiserver 的 `pvpn_api_proxy_url` 设置（桌面端 PVPN
  设置页）。旧的公开地址保留在设置里，可随时切回。

## 不要做的事

- **不要部署在自家新加坡/凤凰城 VPS 上**：绕 CAPTCHA 靠的是代理出
  口 IP 不被 Proton 标记为机房 IP，部署在自家 VPS 上出口还是同一批
  机房 IP，等于白做。
- **不要把代理嵌进 apiserver**：Go 客户端直连本来就行，嵌进去出口
  IP 还是 VPS 的。

## 砍掉的东西

- **`/warp/reg`（WARP 注册）**：返回 404 JSON
  `{"Code":0,"Error":"warp registration not included in this build"}`。
  上游 `warp.js` 依赖 `../src/lib/warp-masque.js`，又依赖
  `warp-endpoints.js`，链太长，apiserver 访客登录也用不到，就不带了。
- 没用 `routing.js`（挂载剥前缀只属于站点部署）、`store.js`（独立部
  署无 store）、`netlify/`、`northflank/`、`choreo/`。

## 同步修改的约定

三个文件的核心是同一份代码，一字不差（生成时校验过）。改核心逻辑
时：**改一处，同步复制到另外两个文件**，只改入口部分（Deno 的
`Deno.serve` 守卫、Vercel 的 Node 适配器、Worker 的 `export default`）
可以各自独立。

各文件的入口差异：

- `deno.ts`：ESM，结尾 `if (import.meta.main) Deno.serve(handleProxyRequest)`，
  并 `export { handleProxyRequest }`；不含任何 TS 独有语法。
- `vercel/api/index.js`：CommonJS，`module.exports = async (req, res) => {...}`，
  内部把 Node 的 req/res 转成 Fetch Request/Response 再调同一份核心；
  `set-cookie` 用 `getSetCookie()` 写回，不合并。
- `worker.js`：ESM，`export default { async fetch(request) { return handleProxyRequest(request) } }`。

## 许可与来源

- 上游：https://github.com/SMH01-MOD-NEXT/ProtonVPN-Next-WEB ，`proxy/`
  目录，GPLv3。本仓库的 `LICENSE` 是上游 LICENSE 的原样复制。
- 完整调研见 `proton-proxy-selfdeploy-plan-2026-12-03.md`（在原工作区，
  不在本仓库内）。
