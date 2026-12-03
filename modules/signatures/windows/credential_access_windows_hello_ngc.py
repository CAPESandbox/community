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


class WindowsHelloNgcAccess(Signature):
    name = "credential_access_windows_hello_ngc"
    description = "Accesses Windows Hello NGC container data and invokes DPAPI decryption"
    severity = 3
    confidence = 50
    categories = ["credential_access"]
    authors = ["bartblaze"]
    minimum = "1.2"
    evented = True
    ttps = ["T1555"]
    references = [
        "https://www.withsecure.com/en/resources-hub/w-labs/weevilproxy/",
    ]

    filter_apinames = set(
        [
            "NtReadFile",
            "NtQueryAttributesFile",
            "CopyFileA",
            "CopyFileW",
            "CopyFileExW",
            "CryptUnprotectData",
        ]
    )

    native_processes = set(
        [
            "credentialenrollmentmanager.exe",
            "lsass.exe",
            "msmpeng.exe",
            "ngciso.exe",
            "ngccntnrsvc.exe",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ngc_artifacts = {}
        self.dpapi_processes = set()

    @staticmethod
    def _get_process_id(process):
        pid = process.get("process_id") or process.get("pid")
        return str(pid) if pid else ""

    def _get_filenames(self, call):
        filenames = set()

        for argument in (
            "HandleName",
            "FileName",
            "ExistingFileName",
            "NewFileName",
        ):
            filename = self.get_argument(call, argument)
            if filename:
                filenames.add(filename)

        return filenames

    @staticmethod
    def _is_ngc_path(filename):
        filename = filename.lower()

        return (
            "\\windows\\serviceprofiles\\localservice\\appdata\\local\\microsoft\\ngc\\"
            in filename
            or "\\windows\\serviceprofiles\\localservice\\appdata\\local\\microsoft\\ngcctnr\\"
            in filename
        )

    def on_call(self, call, process):
        if not call["status"]:
            return None

        if process.get("process_name", "").lower() in self.native_processes:
            return None

        pid = self._get_process_id(process)
        if not pid:
            return None

        if call["api"] == "CryptUnprotectData":
            self.dpapi_processes.add(pid)
        else:
            for filename in self._get_filenames(call):
                if self._is_ngc_path(filename):
                    self.ngc_artifacts.setdefault(pid, set()).add(filename)

        if pid in self.dpapi_processes and self.ngc_artifacts.get(pid):
            if self.pid:
                self.mark_call()

        return None

    def on_complete(self):
        ret = False

        for pid in sorted(self.dpapi_processes):
            artifacts = self.ngc_artifacts.get(pid, set())
            if not artifacts:
                continue

            ret = True

            for filename in sorted(artifacts):
                self.data.append(
                    {
                        "pid": pid,
                        "api": "CryptUnprotectData",
                        "ngc_file": filename,
                    }
                )

        return ret

