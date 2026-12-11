"""把本机 WorkBuddy 加密凭据解成明文 JSON，供 GitHub Actions Secret 使用。

GitHub Actions runner 上没有 WorkBuddy 客户端运行时，解不开 $wbEncrypted 信封。
在本机（已登录 WorkBuddy 的电脑）运行本工具，把解密后的完整 JSON 存入 Secret。

用法：
    .venv/Scripts/python.exe tools/export_plaintext.py

默认输出当前目录的 plaintext-auth.json（已被 .gitignore 忽略）。
打开该文件全选复制内容 → 存入 Secret WORKBUDDY_AUTH_JSON → 随后删除该文件。

注意：输出文件等同账号密码。不要发聊天、不要提交 git。
"""

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import signin  # noqa: E402

DEFAULT_OUTPUT = "plaintext-auth.json"


def export(auth_file=None, output=DEFAULT_OUTPUT):
    """解密本机凭据并写入明文 JSON。返回输出路径。"""
    if not auth_file:
        auth_file, looked_in = signin.find_auth_file()
        if not auth_file:
            raise SystemExit("未找到本机 WorkBuddy 凭据文件。已检查：\n  " +
                             "\n  ".join(looked_in))
    session = signin.load_session(auth_file)
    resolved = signin.resolve_session(session)

    token = resolved["auth"]["accessToken"]
    if signin._token_format(token) != "plaintext":
        raise signin.AuthError("UNSUPPORTED_ENVELOPE")

    with open(output, "w", encoding="utf-8") as handle:
        json.dump(resolved, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="在本机解密 WorkBuddy 凭据，导出可放入 GitHub Secret 的明文 JSON")
    parser.add_argument("-o", "--output", default=DEFAULT_OUTPUT,
                        help="输出文件路径（默认 %(default)s，已 gitignore）")
    parser.add_argument("--auth-file", default=None,
                        help="指定凭据文件；默认自动探测本机路径")
    args = parser.parse_args(argv)

    path = export(args.auth_file, args.output)
    print("已导出明文凭据：%s" % os.path.abspath(path))
    print("下一步：全选复制该文件内容 → GitHub Secret WORKBUDDY_AUTH_JSON → 用完删除本文件")
    print("警告：该文件等同账号密码，不要提交 git 或发给他人。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
