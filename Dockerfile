# 猎影 IR-Hunter · Linux 容器（基础镜像，不含 PS7）— v1.3.0
# 基于 python:3.12-slim（Debian 13 trixie）；源码经 内部源码库 git archive 组装
# DEF-L1 修复：modelcfg_proto/（model_config.py）与 gate_proto/ 必须随镜像，
#   ir_ui.py L127-130 开发态兄弟目录 sys.path 机制依赖它们；缺 model_config 时
#   /api/config 500 且看板「开始」直接 ModuleNotFoundError。
FROM python:3.12-slim

# 非 root 运行
RUN groupadd -r irhunter -g 1000 && useradd -r -u 1000 -g irhunter -m -d /app irhunter

# 时区
ENV TZ=Asia/Shanghai
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone

# 语言/编码
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8 PYTHONUNBUFFERED=1

# 工作目录与源码
WORKDIR /app
COPY app/ /app/app/
# 开发态兄弟目录（sys.path 机制，DEF-L1）
COPY modelcfg_proto/ /app/modelcfg_proto/
COPY gate_proto/ /app/gate_proto/
COPY mcp_proto/ /app/mcp_proto/
COPY release/VERSION /app/release/VERSION
COPY release/build/vendor/ir-kit-work/ /app/release/build/vendor/ir-kit-work/
# ★ v1.5.1：kit 是猎影包产物（release/build 被 gitignore，里面的脚本是旧版），改过的脚本必须显式覆盖，
#   否则「本地执行模式」（IR_TOOLS_URL 未设、平台容器内直接跑采集）仍会用旧版 ir_remote_run（无 pywinrm 通道）
COPY tools/kit-patches/ir_remote_run.py /app/release/build/vendor/ir-kit-work/skills/incident-response/scripts/ir_remote_run.py
COPY tools/kit-patches/01-triage-win.ps1 /app/release/build/vendor/ir-kit-work/skills/incident-response/scripts/01-triage-win.ps1
# ★ v1.5.37：evtlog 单通道超时补丁（vendor 里是旧版脚本，必须显式覆盖）
COPY tools/kit-patches/ir_evtlog_collect.ps1 /app/release/build/vendor/ir-kit-work/skills/incident-response/scripts/ir_evtlog_collect.ps1

# 数据卷：cases 与 data 分离，镜像不含数据
VOLUME ["/cases", "/data"]
ENV IR_HUNTER_DB=/data/irhunter.db
ENV IR_HUNTER_CASES_ROOT=/cases

# ★ 2026-12-13 远程下发通道依赖：系统 ssh 客户端 + paramiko
#   实测：镜像原本两者都没有，`ir_remote_run --transport ssh` 直接报
#   「找不到系统 ssh 客户端」—— 远程主线根本走不通。
USER root
# ★ 2026-12-13：不再装 openssh-client —— 本环境 Debian 源不可达（apt-get update 无限重试，
#   构建卡 15 分钟以上实测），而远程下发走 paramiko（口令认证），系统 ssh 非必需。
RUN pip install --no-cache-dir -i https://mirrors.aliyun.com/pypi/simple/ paramiko pywinrm requests-ntlm \
 && rm -rf /root/.cache/pip
USER irhunter
EXPOSE 8765

# 健康检查打 /healthz（公开端点，auth on 下也 200）
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8765/healthz',timeout=3).status==200 else 1)"

# 启动：绑 0.0.0.0（非回环必须 auth on——ir_ui.py 启动守卫强制）
CMD ["python", "/app/app/ir_ui.py", \
     "--host", "0.0.0.0", "--port", "8765", \
     "--cases-root", "/cases", "--auth", "on"]
