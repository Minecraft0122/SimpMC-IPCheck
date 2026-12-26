# SimpMC-IPCheck

基于 **AuthMe 历史 IP** 的进服校验插件：拦截机房 / VPS / 云主机、代理 / VPN、非允许地区，以及手动维护的 IP 黑白名单。

适用于 **Paper 26.1.2+ / Java 25**。

## 主要能力

- **历史 IP 校验**：读取 AuthMe 的注册 IP（首次登录）与最近登录 IP，注册时就不合规的账号即使换网也无法进入
- **机房 / 代理库（离线）**：内置 75 个数据源、约 1.2 MB 网段，含国内外云厂商、长尾机房、防弹机房、Tor / VPN，登录判定不产生任何网络请求
- **国家 / 地区限制**：默认只允许中国大陆；内置全球 200+ 国家/地区网段（五大 RIR 汇总）；本地库查不到时，用 API 返回的归属地作为判定依据（多渠取多数）
- **代理检测 API（可选）**：IPHub、ProxyRadar、proxycheck.io、isproxyip、ipinfo（含 Lite 套餐）、Cloudflare Radar(ASN)，支持多渠交叉校验
- **进服复核**：玩家进服后异步再问一次代理 API，命中违规直接踢出，全程不阻塞主线程；命中缓存时不消耗额度
- **指令并发查询**：`/ipcheck check` 一次性并发请求全部渠道、不读缓存、不提前中止，每 5 秒报告进度，完成后输出每个渠道的原始结果（含失败原因）
- **扫描进度分级**：`/ipcheck scan` 按账号总数决定输出间隔：<1k → 10 秒，<5k → 30 秒，<1w → 60 秒，<1.5w → 90 秒，<2w → 120 秒，<5w → 300 秒（≥5w 沿用 300 秒）
- **IP 黑白名单**：支持 CIDR、临时 / 永久、理由与操作人
- **玩家白名单**：`whitelist.yml` 独立维护，也可用命令增删，被放行的请求仍会记录并标记
- **审计与记录**：查询审计、进服拦截记录、AuthMe 全库扫描结果
- **归属地查询（可选）**：ip-api.com，默认关闭

## 安装

1. 把 `SimpMC-IPCheck-1.4.0.jar` 放进 `plugins/`
2. 安装并启用 AuthMe（本插件通过 AuthMe API 读取玩家 IP）
3. 启动服务器，生成 `plugins/SimpMC-IPCheck/` 下的配置文件后按需调整

## 命令

主命令 `/ipcheck`，别名 `/ipc`、`/ip`。中文子命令同样可用。

| 命令 | 说明 | 权限 |
|---|---|---|
| `/ipcheck <玩家>` | 注册 IP、最近登录 IP、当前 IP、归属地 | `ipcheck.query` |
| `/ipcheck alts <玩家>` | 同 IP / 同网段的其他账号 | `ipcheck.alts` |
| `/ipcheck ip <IP>` | 最近登录使用该 IP 的账号 | `ipcheck.query` |
| `/ipcheck check <IP>` | 机房库、IP 规则、国家逐项检查，并**并发**查询全部代理渠道（不用缓存、不提前中止），每 5 秒报告进度，最后输出每个渠道的完整结果 | `ipcheck.query` |
| `/ipcheck scan` | 扫描 AuthMe 全部账号的历史 IP | `ipcheck.scan` |
| `/ipcheck findings [页码]` | 查看扫描命中结果 | `ipcheck.scan` |
| `/ipcheck attempts [页码]` | 查看进服拦截记录（含白名单放行） | `ipcheck.audit` |
| `/ipcheck rules [页码]` | 查看 IP 黑白名单 | `ipcheck.rules` |
| `/ipcheck block <IP或CIDR> [时长] [理由]` | 加入黑名单，时长如 `perm` / `7d` | `ipcheck.rules` |
| `/ipcheck unblock <IP或CIDR>` | 移出黑名单 | `ipcheck.rules` |
| `/ipcheck allow <IP或CIDR> [理由]` | 加入 IP 白名单 | `ipcheck.rules` |
| `/ipcheck unallow <IP或CIDR>` | 移出 IP 白名单 | `ipcheck.rules` |
| `/ipcheck whitelist add\|remove\|list [玩家]` | 玩家白名单（绕过检查但仍记录） | `ipcheck.whitelist` |
| `/ipcheck audit [页码]` | 查看查询审计 | `ipcheck.audit` |
| `/ipcheck geo <IP>` | 归属地查询（需开启 `geo.enabled`） | `ipcheck.geo` |
| `/ipcheck reload` | 重载配置、消息、名单与数据快照 | `ipcheck.admin.reload` |
| `/ipcheck status` | 查看内置库 / 属地库 / 代理缓存的大小与 scan 状态 | `ipcheck.admin` |
| `/ipcheck purge [cloud\|country\|reputation\|all] [confirm]` | 注销「注册 IP 违规」的账号（基于最近一次 scan；默认 scope 为注册 IP；默认只预览，confirm 才执行） | `ipcheck.admin` |

其他权限：`ipcheck.notify`（接收同 IP 提醒）、`ipcheck.bypass`（登录时跳过检查）、`ipcheck.*`（全部）。

## 配置要点

- `rules.check-registration-ip`：是否用 AuthMe 注册 IP 做历史校验（默认开）
- `registration.block-noncompliant`：阻止不合规 IP 注册新账号（总开关，默认开；不影响已注册账号）。若启用了代理检测渠道而该 IP 的检测尚未完成（不是所有渠道都有缓存结果），也会暂缓注册并提示稍后再试，同时后台补查
- `enforcement.login.*` / `enforcement.register.*`：**登录与注册分别控制**的拦截开关，每项可选 `proxy` 代理、`public-proxy` 公开代理、`vpn`、`hosting`（API hosting 标记 + 内置机房/IDC 网段库）、`tor`、`country`（属地不在 `country.allowed` 内）。登录默认：proxy/vpn/tor/public-proxy/country 开、hosting 关；注册默认全部开
- `country.allowed`：允许的国家/地区代码，默认只允许 `CN`（是否启用看 `enforcement.*.country`）
- `builtin.block-providers`：内置离线查询库中默认拦截的数据源列表；`cloudflare` / `jdcloud` 默认不拦（CDN 边缘段）
- `builtin.update.*`：每 24 小时从上游刷新网段，失败保留旧快照；国内可把 `base-url` 换成 jsDelivr 镜像
- `block-asns`（顶层）：所有渠道通用的 ASN 黑名单——既按内置段表映射到数据源，也作用于 API 返回的 ASN
- 旧版的 `datacenter.*` 与 `reputation.block-asns` 仍可读，升级时会自动把 `datacenter` 改名为 `builtin`
- `reputation.*`：六个检测渠道的密钥与开关；`min-confirmations` 控制几渠一致才拦截，`stop-on-block` 命中即停以省额度
- `reputation.check-on-join` / `kick-on-join`：进服后异步复核，命中是否踢人（覆盖代理特征与 API 归属地）
- 渠道触发 HTTP 429 限流或 401/403 拒绝密钥时，每个渠道在会话内只警告一次，之后静默继续使用缓存
- 玩家白名单在独立的 `whitelist.yml`

所有配置项、消息文本均为中文注释，升级时会自动把新配置项插入到模板中的对应位置。

## 数据来源

- [rezmoss/cloud-provider-ip-addresses](https://github.com/rezmoss/cloud-provider-ip-addresses)（CC0-1.0）：67 个云 / CDN / VPN 数据源
- [Cloudflare 公开接口](https://api.cloudflare.com/client/v4/ips)：Cloudflare 边缘段与 JD 云段
- [RIPEstat](https://stat.ripe.net)：中国云厂商、长尾机房、防弹机房的 BGP 宣告（网易、字节、腾讯、金山云、UCloud、淘宝 CDN、Aeza、M247、靠谱云、FlokiNET、xTom 等）
- 五大 RIR（APNIC / ARIN / RIPE / LACNIC / AFRINIC）delegated stats：全球 200+ 国家/地区网段（gzip 内置，约 1.1 MB）

## 构建

```powershell
# 刷新数据快照后打包（需要能访问上游）
powershell -File tools\build.ps1

# 纯离线打包
powershell -File tools\build.ps1 -SkipData -Offline
```

产物：`target/SimpMC-IPCheck-1.4.0.jar`

## 许可

[GNU Affero General Public License v3.0](LICENSE)

## 版本与发版约定

当前版本（最新已发布）：**1.4.0**

本项目采用语义化版本（`主版本.次版本.修订号`），并约定：**版本号只在发布时变更**——日常的修改提交不要改 `pom.xml` 里的版本号，发布时由发版脚本统一升级。

- 破坏性改动 / 大功能：`2.0.0`、`1.1.0`
- 新增功能：`1.1.0`
- 修复与微调：`1.0.1`

版本号只写在 `pom.xml` 一处，`plugin.yml` 与 jar 文件名都引用 `${project.version}`。发版时执行：

```powershell
pwsh -File tools\release.ps1 -Version 1.4.0
```

脚本会依次完成：校验版本号未被占用 → 改写 `pom.xml` → 构建 → 提交 → 打 `v1.4.0` 标签 → 推送 → 创建 GitHub Release 并上传 jar。

也就是说：工作期间的提交里 `pom.xml` 一直保持上一个已发布的版本号，直到执行发版脚本那一刻才改变。

### 配置 / 文案的自动更新

- `config.yml` 与 `messages.yml` 头部各有一个版本号（`config-version`、`messages-version`）
- 默认配置或默认文案有改动时，把对应版本号 +1；插件启动时发现文件版本旧了会自动更新：
  - `config.yml`：自动补齐新增项、迁移改名（`datacenter` → `builtin`），**保留你的配置值**
  - `messages.yml`：用新的默认文案覆盖，旧文件备份为 `messages.yml.bak`
- 修改默认配置或默认文案的提交里，记得同时递增这两个版本号
