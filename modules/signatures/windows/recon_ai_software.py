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

import re

from lib.cuckoo.common.abstracts import Signature


class AiSoftwareDiscovery(Signature):
    name = "recon_ai_software"
    description = "Searches for installed AI or machine-learning software"
    severity = 1  # low severity, could be increased if often seen ITW
    confidence = 50
    categories = ["discovery"]
    authors = ["bartblaze"]
    minimum = "1.3"
    ttps = ["T1518"]  # MITRE v7,8
    references = [
        "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/",
    ]

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)

        self.ai_software_pattern = re.compile(
            r"(?:^|[\s/\\=:,\"'-])(ollama|vllm|langchain|llama_index|mlflow)\b",
            re.I,
        )

    def run(self):
        found_matches = set()

        commands = self.results.get("behavior", {}).get("summary", {}).get("executed_commands", [])

        for command in commands:
            matches = self.ai_software_pattern.findall(command)

            if not matches:
                continue

            found_matches.update(match.lower() for match in matches)
            self.data.append(
                {
                    "command": command,
                    "ai_software": sorted(set(match.lower() for match in matches)),
                }
            )

        return bool(found_matches)
