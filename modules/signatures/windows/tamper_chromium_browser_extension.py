# Copyright (C) 2026 bartblaze
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <http://www.gnu.org/licenses/>.

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.utils import re


class TamperChromiumBrowserExtension(Signature):
    name = "tamper_chromium_browser_extension"
    description = "Non-browser process modifies Chromium extension source files"
    severity = 1  # experimental
    confidence = 50
    categories = ["browser", "credential_access"]
    authors = ["bartblaze"]
    minimum = "1.2"
    evented = True
    ttps = ["T1176"]
    references = [
        "https://www.withsecure.com/en/resources-hub/w-labs/weevilproxy/",
    ]

    filter_apinames = set(
        [
            "NtWriteFile",
            "CopyFileA",
            "CopyFileW",
            "CopyFileExW",
            "MoveFileExA",
            "MoveFileExW",
            "MoveFileWithProgressA",
            "MoveFileWithProgressW",
        ]
    )

    browser_processes = set(
        [
            "brave.exe",
            "chrome.exe",
            "chromium.exe",
            "elevation_service.exe",
            "googleupdate.exe",
            "microsoftedgeupdate.exe",
            "msedge.exe",
            "msedgewebview2.exe",
            "opera.exe",
            "opera_autoupdate.exe",
            "opera_gx.exe",
            "vivaldi.exe",
            "yandex.exe",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.matches = set()
        self.ret = False

        self.extension_source = re.compile(
            r".*\\extensions\\[a-p]{32}\\[^\\]+\\.*\.(?:html|htm|js|json)$",
            re.I,
        )

    def _get_written_filenames(self, call):
        if call["api"] == "NtWriteFile":
            filename = self.get_argument(call, "HandleName")
            return set([filename]) if filename else set()

        if call["api"] in (
            "CopyFileA",
            "CopyFileW",
            "CopyFileExW",
            "MoveFileExA",
            "MoveFileExW",
            "MoveFileWithProgressA",
            "MoveFileWithProgressW",
        ):
            filename = self.get_argument(call, "NewFileName")
            return set([filename]) if filename else set()

        return set()

    def on_call(self, call, process):
        if not call["status"]:
            return None

        if process.get("process_name", "").lower() in self.browser_processes:
            return None

        for filename in self._get_written_filenames(call):
            if not self.extension_source.match(filename):
                continue

            self.matches.add(filename)
            self.ret = True

            if self.pid:
                self.mark_call()

        return None

    def on_complete(self):
        if not self.ret:
            return False

        for filename in sorted(self.matches):
            self.data.append({"modified_extension_file": filename})

        return True
