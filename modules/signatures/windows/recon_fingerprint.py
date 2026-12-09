# Copyright (C) 2012,2015 Claudio "nex" Guarnieri (@botherder), Optiv, Inc. (brad.spengler@optiv.com)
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


class Fingerprint(Signature):
    name = "recon_fingerprint"
    description = "Collects information to fingerprint the system"
    severity = 3
    confidence = 75
    categories = ["discovery"]
    authors = ["nex", "Optiv", "bartblaze"]
    minimum = "1.2"
    ttps = ["T1012", "T1082"]  # MITRE v6,7,8
    mbcs = ["OB0007", "E1082"]
    mbcs += ["OC0008", "C0036"]  # micro-behaviour

    def run(self):
        indicators = (
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\DigitalProductId$",
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\ProductId$",
            r".*\\Microsoft\\Internet Explorer\\Registration\\ProductId$",
            r".*\\Microsoft\\Cryptography\\MachineGuid$",
            r".*\\HARDWARE\\DESCRIPTION\\System\\SystemBIOSDate$",
        )

        os_version_indicators = (
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\InstallDate$",
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\BuildLabEx$",
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\EditionID$",
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\InstallationType$",
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\ProductName$",
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\RegisteredOrganization$",
            r".*\\Microsoft\\Windows NT\\CurrentVersion\\RegisteredOwner$",
        )

        for indicator in indicators:
            match = self.check_read_key(pattern=indicator, regex=True)
            if match:
                self.data.append({"regkey": match})
                return True

        os_matches = []
        for indicator in os_version_indicators:
            match = self.check_read_key(pattern=indicator, regex=True)
            if match:
                os_matches.append(match)

        if len(os_matches) >= 4:
            for match in os_matches:
                self.data.append({"regkey": match})
            return True

        return False
