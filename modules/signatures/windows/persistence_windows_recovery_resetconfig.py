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


class WindowsRecoveryResetConfig(Signature):
    name = "persistence_windows_recovery_resetconfig"
    description = "Writes Windows Recovery ResetConfig.xml for persistence across system resets"
    severity = 3
    confidence = 90
    categories = ["persistence"]
    authors = ["bartblaze"]
    minimum = "1.2"
    evented = True
    ttps = ["T1542"]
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
            "MoveFileWithProgressTransactedW",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.matches = set()
        self.ret = False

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
            "MoveFileWithProgressTransactedW",
        ):
            filename = self.get_argument(call, "NewFileName")
            return set([filename]) if filename else set()

        return set()

    def on_call(self, call, process):
        if not call["status"]:
            return None

        for filename in self._get_written_filenames(call):
            if "\\recovery\\oem\\resetconfig.xml" not in filename.lower():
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
            self.data.append({"file": filename})

        return True

