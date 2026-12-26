# NOTICE · 署名、授权与第三方声明

项目：**猎影 · 应急响应工具箱（IR-Hunter）**
著作权人：**安全孺子牛**
许可：**Apache License, Version 2.0**（全文见 [LICENSE](LICENSE)）

本项目依据 Apache License 2.0 授权。再分发或引用时，请保留 `LICENSE`、本 `NOTICE.md` 与作者署名「安全孺子牛」及版本号；不得暗示原作者为衍生作品背书。

## 第三方组件

以下组件随本仓库或发布镜像分发，其授权归各自权利人所有，不因本项目采用 Apache-2.0 而改变：

| 组件 | 授权 | 位置 / 说明 |
|---|---|---|
| Spectre.css v0.5.9 | MIT | `app/vendor/spectre.min.css` |
| BusyBox | GPL-2.0 | `tools/kit-patches/busybox`；Linux 工具镜像内的静态采集辅助程序 |
| Python 运行依赖（经 pip 安装） | 各自许可（如 paramiko LGPL-2.1、pywinrm MIT、requests-ntlm MIT、python-evtx Apache-2.0 等，具体以安装包元数据为准） | 构建 `Dockerfile` / `Dockerfile.tools` 时安装，不随本源码仓库重新分发源码 |
| 基础容器镜像与运行时（`python:3.12-slim`、`mcr.microsoft.com/powershell:7.4-ubuntu-22.04`、ICU 库、PostgreSQL 容器） | 各自许可 | 仅在构建/运行时通过镜像引用 |

`release/build/vendor/ir-kit-work/` 下的猎影应急响应专家包快照（采集脚本、判据、参考文档）为本项目自有内容，随本项目按 Apache-2.0 发布。

## 使用边界

- 本工具仅用于**已获得明确授权**的资产；使用者须自行确认授权范围并遵守适用法律法规。
- 软件按「现状」提供，不附带任何明示或默示担保；详见 LICENSE。
- 本项目不承诺验证码具备抗 OCR 能力；`IR_HUNTER_CAPTCHA=off` 与 `IR_HUNTER_CAPTCHA_TEST_ANSWER=1` 仅限自动化测试环境。
