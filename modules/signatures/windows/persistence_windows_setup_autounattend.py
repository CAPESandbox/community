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


class WindowsSetupAutounattend(Signature):
    name = "persistence_windows_setup_autounattend"
    description = "Creates autounattend.xml on Windows Setup media after identifying boot.wim"
    severity = 3
    confidence = 90
    categories = ["persistence"]
    authors = ["bartblaze"]
    minimum = "1.2"
    evented = True
    references = [
        "https://www.withsecure.com/en/resources-hub/w-labs/weevilproxy/",
    ]

    filter_apinames = set(
        [
            "NtReadFile",
            "NtQueryAttributesFile",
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

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)

        self.event_count = 0
        self.boot_wim_drives = {}
        self.autounattend_drives = {}
        self.boot_wim_matches = {}
        self.autounattend_matches = {}

        self.boot_wim = re.compile(r".*?([a-z]:)\\sources\\boot\.wim$", re.I)
        self.autounattend = re.compile(r".*?([a-z]:)\\autounattend\.xml$", re.I)

    def _get_read_filename(self, call):
        if call["api"] == "NtReadFile":
            return self.get_argument(call, "HandleName")

        if call["api"] == "NtQueryAttributesFile":
            return self.get_argument(call, "FileName")

        return None

    def _get_written_filename(self, call):
        if call["api"] == "NtWriteFile":
            return self.get_argument(call, "HandleName")

        if call["api"] in (
            "CopyFileA",
            "CopyFileW",
            "CopyFileExW",
            "MoveFileExA",
            "MoveFileExW",
            "MoveFileWithProgressA",
            "MoveFileWithProgressW",
        ):
            return self.get_argument(call, "NewFileName")

        return None

    def on_call(self, call, process):
        if not call["status"]:
            return None

        self.event_count += 1

        filename = self._get_read_filename(call)
        if filename:
            boot_wim_match = self.boot_wim.match(filename)

            if boot_wim_match:
                drive = boot_wim_match.group(1).lower()

                if drive not in self.boot_wim_drives:
                    self.boot_wim_drives[drive] = self.event_count

                self.boot_wim_matches.setdefault(drive, set()).add(filename)

        filename = self._get_written_filename(call)
        if filename:
            autounattend_match = self.autounattend.match(filename)

            if autounattend_match:
                drive = autounattend_match.group(1).lower()

                if (
                    drive in self.boot_wim_drives
                    and self.boot_wim_drives[drive] < self.event_count
                ):
                    self.autounattend_drives.setdefault(drive, self.event_count)
                    self.autounattend_matches.setdefault(drive, set()).add(filename)

                    if self.pid:
                        self.mark_call()

        return None

    def on_complete(self):
        matching_drives = set(self.boot_wim_drives).intersection(self.autounattend_drives)
        if not matching_drives:
            return False

        for drive in sorted(matching_drives):
            for filename in sorted(self.boot_wim_matches.get(drive, set())):
                self.data.append({"boot_wim": filename})

            for filename in sorted(self.autounattend_matches.get(drive, set())):
                self.data.append({"autounattend": filename})

        return True

