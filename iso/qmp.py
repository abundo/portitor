#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Sends one QMP command to an iso/vm.sh virtual machine started with VM_QMP=1:

    iso/qmp.py SOCKET COMMAND [JSON-ARGUMENTS]

e.g. iso/qmp.py build/vm-fw1/qmp.sock set_link '{"name": "n03", "up": false}'
cuts NIC 03's cable (the netdev ids of VM_NICS are n<suffix>), and
iso/qmp.py SOCKET quit pulls the power. Prints the reply's return value as
JSON; exits 1 on a QMP error, 255 when the socket doesn't answer.
"""

import json
import socket
import sys

if len(sys.argv) not in (3, 4):
    sys.exit(__doc__)
path, command = sys.argv[1], sys.argv[2]
args = json.loads(sys.argv[3]) if len(sys.argv) == 4 else {}
try:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(path)
    f = s.makefile("rw")
    f.readline()  # the greeting

    def call(execute, **arguments):
        f.write(json.dumps({"execute": execute, "arguments": arguments}) + "\n")
        f.flush()
        while True:
            line = f.readline()
            if not line:  # quit closes the socket
                return {"return": {}}
            reply = json.loads(line)
            if "return" in reply or "error" in reply:
                return reply

    call("qmp_capabilities")
    reply = call(command, **args)
except (OSError, ValueError):
    sys.exit(255)
if "error" in reply:
    print(reply["error"].get("desc", reply["error"]), file=sys.stderr)
    sys.exit(1)
print(json.dumps(reply["return"]))
