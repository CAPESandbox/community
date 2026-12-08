# Copyright (C) 2026 bartblaze
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.utils import re


class BrowserDpapiAccess(Signature):
    name = "infostealer_browser_dpapi"
    description = "Non-browser process accessed browser credential via DPAPI, likely to steal credentials"
    severity = 1 # experimental, should catch things such as SharpChrome, DonPAPI, etc.
    categories = ["infostealer"]
    authors = ["bartblaze"]
    minimum = "1.2"
    evented = True
    ttps = ["T1555", "T1555.003"]

    filter_apinames = set(
        [
            "NtCreateFile",
            "NtOpenFile",
            "NtReadFile",
            "NtQueryAttributesFile",
            "CopyFileA",
            "CopyFileW",
            "CopyFileExW",
            "CryptUnprotectData",
        ]
    )

    browser_processes = set(
        [
            "arc.exe",
            "brave.exe",
            "centbrowser.exe",
            "chrome.exe",
            "chromium.exe",
            "dragon.exe",
            "elevation_service.exe",
            "firefox.exe",
            "iridium.exe",
            "librewolf.exe",
            "msedge.exe",
            "msedgewebview2.exe",
            "opera.exe",
            "opera_gx.exe",
            "palemoon.exe",
            "qqbrowser.exe",
            "slimjet.exe",
            "sogouexplorer.exe",
            "thorium.exe",
            "vivaldi.exe",
            "waterfox.exe",
            "yandex.exe",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)

        self.browser_artifacts = {}
        self.dpapi_calls = set()

        chromium_browsers = (
            r"(?:"
            r"7Star\\7Star|"
            r"Amigo|"
            r"BraveSoftware\\Brave-Browser|"
            r"CentBrowser|"
            r"Chedot|"
            r"Chromium|"
            r"CocCoc\\Browser|"
            r"Comodo\\Dragon|"
            r"DCBrowser|"
            r"Elements Browser|"
            r"Epic Privacy Browser|"
            r"Google\\Chrome(?: Beta| SxS)?|"
            r"Kometa|"
            r"Microsoft\\Edge|"
            r"Opera Software\\Opera Neon|"
            r"Orbitum|"
            r"Sputnik\\Sputnik|"
            r"Tencent\\QQBrowser|"
            r"Torch|"
            r"uCozMedia\\Uran|"
            r"Vivaldi|"
            r"Yandex\\YandexBrowser"
            r")"
        )

        self.browser_data_indicators = [
            # Chromium DPAPI-protected master-key store
            re.compile(
                r".*\\%s\\User Data\\Local State$" % chromium_browsers,
                re.I,
            ),
            # Chromium databases
            re.compile(
                r".*\\%s\\User Data\\(?:[^\\]+\\)*(?:Login Data|Web Data|Cookies)"
                r"(?:-(?:journal|shm|wal))?$" % chromium_browsers,
                re.I,
            ),
            # Opera
            re.compile(
                r".*\\Opera Software\\(?:Opera Stable|Opera GX Stable)"
                r"\\(?:[^\\]+\\)*(?:Login Data|Web Data|Cookies)"
                r"(?:-(?:journal|shm|wal))?$",
                re.I,
            ),
            re.compile(
                r".*\\Opera Software\\(?:Opera Stable|Opera GX Stable)\\Local State$",
                re.I,
            ),
        ]

    def _get_process_id(self, process):
        return process.get("process_id", process.get("pid", self.pid))

    def _get_filename(self, call):
        for argument in ("HandleName", "FileName", "ExistingFileName"):
            filename = self.get_argument(call, argument)
            if filename:
                return filename

        return None

    def _is_browser_artifact(self, filename):
        for indicator in self.browser_data_indicators:
            if indicator.match(filename):
                return True

        return False

    def _add_matches(self, process, pid):
        self.add_match(process, "api", "CryptUnprotectData")

        for filename in sorted(self.browser_artifacts.get(pid, set())):
            self.add_match(process, "file", filename)

        if self.pid:
            self.mark_call()

    def on_call(self, call, process):
        process_name = process["process_name"].lower()
        if process_name in self.browser_processes:
            return None

        pid = self._get_process_id(process)

        if call["api"] == "CryptUnprotectData":
            self.dpapi_calls.add(pid)

            if self.browser_artifacts.get(pid):
                self._add_matches(process, pid)
                return True

            return None

        filename = self._get_filename(call)
        if not filename or not self._is_browser_artifact(filename):
            return None

        self.browser_artifacts.setdefault(pid, set()).add(filename)

        if pid in self.dpapi_calls:
            self._add_matches(process, pid)
            return True

        return None

