# WorkBuddy 自动签到（GitHub Actions 版）

GitHub Actions 云端定时领取 **WorkBuddy** 每日签到积分与成长中心全部奖励：Buddy 旅行礼物、派 Buddy、开盲盒、领任务、连登兑换、断登补签全覆盖。无需安装依赖，不消耗 Token，电脑关机也照跑。

> 只覆盖 WorkBuddy。原仓库的 **Qoder CN**（独立 `qoder_signin.py`）与 **本机 Windows/macOS 定时任务安装脚本**不在本项目内——前者需另加脚本和凭据，后者由 GitHub Actions 定时取代。

- 签到脚本：[88lin/workbuddy-auto-signin](https://github.com/88lin/workbuddy-auto-signin) 最新版**完整原版**（159KB，未删减）
- 云端工作流：[zqw666/workbuddy-auto-signin](https://github.com/zqw666/workbuddy-auto-signin) 的 `daily-signin.yml`（少量适配）

脚本与上游功能完全一致：断登补签、轮询补签、429 并发回查、新活动/礼包/等级任务、网络退避重试、多账号清单、Server酱通知、`doctor` 等全部保留。云端真正跑不了的只有**加密信封凭据解密**（依赖本机客户端运行时），明文凭据下这段代码不会触发，留着不影响，且本地拉取该仓库时仍可用。

多账号走 workflow 拆 Secret 的方案（每次只注入一份凭据），因此脚本自己的 `accounts/` 清单在 Actions 上用不到——代码保留，本地跑时可用。

## 前置条件

- 自己的 WorkBuddy 账号，且桌面端登录过至少一次（凭据文件才会生成）
- 一个 GitHub 账号（免费版够用）
- **Secret 必须是明文凭据**：桌面端 `workbuddy-desktop.info` 里的 `accessToken` 现在是 `{"$wbEncrypted":1,...}` 信封，GitHub Actions 没有客户端运行时解不开；需先按第 1 步在本机导出明文。

## 部署

### 1. 导出凭据（关键：必须解成明文）

桌面端凭据文件里的 `accessToken` 现在是**加密信封**（`{"$wbEncrypted":1,...}`）。GitHub Actions 上没有 WorkBuddy 客户端，直接复制这段 JSON 会报 `AUTH_ERROR / RUNTIME_NOT_FOUND`。

在**已登录 WorkBuddy 的本机**运行导出工具（纯标准库，任意 Python 3 均可）：

```bash
python tools/export_plaintext.py
# 或按本项目约定：.venv/Scripts/python.exe tools/export_plaintext.py
```

自动探测凭据文件，解密后写出 `plaintext-auth.json`（已 gitignore）。**全选复制该文件的完整内容**，存进第 3 步的 Secret。用完删除该文件。

工具自动探测的路径（一般不用手填）：

| 系统 | 路径 |
|---|---|
| Windows | `%LOCALAPPDATA%\CodeBuddyExtension\Data\Public\auth\workbuddy-desktop.info` |
| macOS | `~/Library/Application Support/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info` |
| Linux | `~/.local/share/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info` |

> 原始凭据文件和导出的明文文件都等同账号密码。不要发聊天、不要提交 git，只放进 GitHub Secret。

### 2. 上传到 GitHub

先在网页建空仓库：<https://github.com/new> → 名字 `workbuddy-auto-signin` → 选 **Private** → **不要**勾选初始化 README / .gitignore / License（否则本地推送会冲突）。

然后在本地项目目录执行（把 `<你的用户名>` 换成自己的）：

```bash
git remote add origin https://github.com/<你的用户名>/workbuddy-auto-signin.git
git push -u origin main
```

本地目录已经是 git 仓库且已有提交历史，无需 `git init`。推送时若要求认证，用 Personal Access Token（GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic) → 勾 `repo`）：用户名填 GitHub 账号，密码填 token。

> 不建议用 Import / Fork 从 zqw666 导入：那会把旧的 42KB `signin.py` 和旧 workflow 原样搬过来，正是本项目要替换的；Fork 还会强制 public 且默认关闭 Actions。

### 3. 配置 Secret

仓库 → Settings → Secrets and variables → Actions → New repository secret：

| Name | 内容 | 必填 |
|---|---|---|
| `WORKBUDDY_AUTH_JSON` | 第 1 步导出的明文 JSON（`accessToken` 是字符串） | 是 |
| `WORKBUDDY_SERVERCHAN_SENDKEY` | Server酱 SendKey（如 `SCT...` 或 `sctp...t...`） | 否，不配则无推送 |

多账号填 `{"标签1": <完整JSON>, "标签2": <完整JSON>}`，工作流会逐个串行跑。

### 4. 验证

仓库 → Actions → 左侧选 **WorkBuddy 每日签到** → Run workflow。

日志出现 `ALREADY` 或 `CLAIMED` 即成功。失败时会自动开 issue 告警，修好后下次成功自动关闭。

## 定时任务

| 北京时间 | 动作 |
|---|---|
| 00:05 | 签到 + 成长中心 |
| 08:00 | 再跑一次，补上错过的那轮 |

## 更新签到脚本

`signin.py` 与上游完全一致，可直接覆盖同步：

```bash
curl -L -o signin.py https://raw.githubusercontent.com/88lin/workbuddy-auto-signin/main/signin.py
```

同步后跑测试确认 workflow 调用契约没破：

```bash
.venv/Scripts/python.exe -m unittest discover -s tests -v
```

云端唯一硬约束仍是 Secret 里的凭据必须是明文 token（`accessToken` 为字符串）——这是 Secret 的内容要求，与脚本版本无关。桌面端导出的是加密信封，需重跑第 1 步的导出工具。

## 排错

| 现象 | 处理 |
|---|---|
| `NO_AUTH / WORKBUDDY_AUTH_JSON 为空` | Secret 没配或名字拼错 |
| `AUTH_ERROR / RUNTIME_NOT_FOUND` | Secret 里是加密信封（桌面端导出的原始 JSON）。在本机跑 `python tools/export_plaintext.py`，把明文输出存入 Secret |
| `NO_SESSION / HTTP 401` | token 过期；重新登录桌面端，更新 Secret |
| `HTTP 403` | 权限/业务拒绝，查运行日志的 `AUTH_REJECTED` 详情 |
| Actions 没有运行记录 | 仓库 Actions 被禁用，去 Actions 页启用一次 |
| `NETWORK` | 网络抖动，下次运行自动重试 |

> 建议仓库设为 **Private**：Public 仓库的 Actions 日志和告警 issue 所有人可见，里面带账号昵称。

## 许可

MIT。签到脚本版权归 88lin，云端工作流来自 zqw666。本工具为非官方项目，使用风险自负。
