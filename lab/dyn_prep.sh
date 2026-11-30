#!/bin/sh
# 来宾侧准备：解包、放好 flow/httpd/代码/密码，然后调用 dyn_guest.sh
set -u
rm -rf /tmp/fw /tmp/d615
mkdir -p /tmp/fw/rootfs /tmp/d615
tar -xzf /tmp/fw-rootfs.tgz -C /tmp/fw/rootfs || exit 2
tar -xzf /tmp/fw-rootfs.tgz -C /tmp/d615 || exit 3
tar -xzf /tmp/fwmap.tgz -C /tmp/fw || exit 4
cp /tmp/flow.json /tmp/fw/flow.json
cp /tmp/httpd /tmp/fw/httpd
chmod +x /tmp/fw/httpd
cp /tmp/pw.json /tmp/fw/pw.json
/bin/sh /tmp/dyn_guest.sh
