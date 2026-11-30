#!/bin/sh
# 来宾侧：起 httpd、跑 fwmap dyn、探一次入口、把结果写到 /tmp/walkthrough.log
# 由 lab/dyn_walkthrough.ps1 拷进来执行；密码从 /tmp/fw/pw.json 读，读完立即删。
set -u
LOG=/tmp/walkthrough.log
: > "$LOG"
say() { echo "$@" | tee -a "$LOG"; }

cd /tmp/fw || { echo "no /tmp/fw" | tee -a "$LOG"; exit 1; }
say "== 环境"
python3 --version >> "$LOG" 2>&1
command -v qemu-mips-static >> "$LOG" 2>&1

PW=$(python3 -c "import json;print(json.load(open('/tmp/fw/pw.json', encoding='utf-8-sig'))['password'])" 2>/dev/null)
rm -f /tmp/fw/pw.json

say ""
say "== 第 4 步：fwmap dyn（起服务 + 对照组 + 发包）"
printf '%s\n' "$PW" | sudo -S -p '' env PYTHONPATH=/tmp/fw python3 -m fwmap dyn \
  flow.json --binary httpd --rootfs rootfs \
  --only FUN_00411ec4 \
  --cmd 'touch /tmp/fw_dyn_pwned' --check /tmp/fw_dyn_pwned \
  --port 8080 --max-payloads 1 -o /tmp/fw/dyn.json >> "$LOG" 2>&1
say "dyn exit=$?"

say ""
say "== 第 5 步：副产物检查"
if [ -e /tmp/fw_dyn_pwned ]; then say "出现 /tmp/fw_dyn_pwned —— 命令被执行了"; else say "没有 /tmp/fw_dyn_pwned —— 没有观察到执行"; fi

say ""
say "== 第 6 步：未鉴权访问入口（可选；dyn 刚退，端口可能还在 TIME_WAIT）"
sleep 3
printf '%s\n' "$PW" | sudo -S -p '' /bin/sh -c \
  'cd /tmp/d615 && /usr/bin/qemu-mips-static -L /tmp/d615 ./sbin/httpd > /tmp/httpd-w.log 2>&1 & echo $! > /tmp/httpd.pid' >/dev/null 2>&1
sleep 4
python3 - <<'PY' 2>&1 | tee -a "$LOG"
import http.client
try:
    c = http.client.HTTPConnection("127.0.0.1", 80, timeout=4)
    c.request("GET", "/ntp_sync.cgi?ntp_server=1.2.3.4")
    r = c.getresponse()
    print("status", r.status, r.reason)
    print("body", r.read(200).decode("latin-1", "replace").replace("\n", " ")[:120])
except Exception as e:
    print("端口还没释放（可跳过）：", type(e).__name__, e)
PY
printf '%s\n' "$PW" | sudo -S -p '' pkill -f qemu-mips-static >/dev/null 2>&1
say ""
say "== dyn 摘要"
head -c 1600 /tmp/fw/dyn.json >> "$LOG" 2>/dev/null
