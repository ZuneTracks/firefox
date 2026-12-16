# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

# GeckoW10m: user32.lib precedes WindowsApp.lib in xul's link, so functions
# the Store allows only through an API set (GetSystemMetrics and friends) end
# up imported from user32.dll, which the certification kit rejects. This
# import library binds just those functions to their API set; it is passed in
# LDFLAGS, which come before OS_LIBS, so the linker resolves them here first.

import os
import subprocess

import buildconfig

DLL = "api-ms-win-ntuser-sysparams-l1-1-0.dll"
NAMES = [
    "EnumDisplayDevicesW",
    "EnumDisplayMonitors",
    "EnumDisplaySettingsExW",
    "GetMonitorInfoW",
    "GetSystemMetrics",
    "SystemParametersInfoW",
]

MACHINES = {"arm": "arm", "x86_64": "x64", "aarch64": "arm64"}


def main(output, lib):
    cpu = buildconfig.substs["TARGET_CPU"]
    if cpu not in MACHINES:
        raise Exception("w10m_apiset_lib: unsupported target %s" % cpu)

    text = "LIBRARY %s\nEXPORTS\n" % DLL + "".join("    %s\n" % n for n in NAMES)
    output.write(text.encode("ascii") if "b" in output.mode else text)

    # |output| is buffered until main() returns; llvm-lib needs the module
    # definition on disk now. The action runs from the top of the objdir, so
    # the library goes next to |output|, where the link looks for it.
    lib = os.path.join(os.path.dirname(os.path.abspath(output.name)), lib)
    deffile = lib + ".def.tmp"
    with open(deffile, "w", newline="\n") as f:
        f.write(text)
    try:
        subprocess.check_call([
            buildconfig.substs["AR"],
            "-nologo",
            "-def:%s" % deffile,
            "-machine:%s" % MACHINES[cpu],
            "-out:%s" % lib,
        ])
    finally:
        os.remove(deffile)
