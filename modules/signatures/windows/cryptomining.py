# Copyright (C) 2018 Kevin Ross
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

import re

from lib.cuckoo.common.abstracts import Signature


class CryptominingCommand(Signature):
    name = "cryptomining_command"
    description = "A cryptomining command was executed"
    severity = 3
    confidence = 90
    categories = ["cryptomining", "command"]
    authors = ["bartblaze", "Kevin Ross", "Cuckoo Technologies"]
    minimum = "1.3"
    evented = True
    ttps = ["T1496"]  # MITRE v6,7,8
    mbcs = ["OB0008", "B0018", "B0018.002"]
    references = [
        "blog.talosintelligence.com/2018/01/malicious-xmr-mining.html",
        "www.fireeye.com/blog/threat-research/2018/07/cryptocurrencies-cyber-crime-growth-of-miners.html",
    ]

    def run(self):
        xmr_address_re = r"-u[ ]*4[0-9AB][123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]{93}"
        xmr_strings = ["stratum+tcp://", "xmrig", "xmr-stak", "supportxmr.com:", "dwarfpool.com:", "minergate", "xmr.", "monero."]

        monero_base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

        extended_xmr_address_re = re.compile(
            r"(?:^|\s)(?:-u|--user|--wallet)(?:=|\s+)"
            r"(?:[48][%s]{94}|4[%s]{105})" % (monero_base58, monero_base58),
            re.I,
        )

        extended_stratum_re = re.compile(
            r"stratum(?:\+(?:tcp|ssl|tls|udp)|[12]\+tcp)?://",
            re.I,
        )

        pool_argument_re = re.compile(
            r"(?:^|\s)(?:-o|--url|--pool)(?:=|\s+)\S+",
            re.I,
        )

        miner_re = re.compile(
            r"(?:xmrig-proxy|xmrig|xmr-stak-rx|xmr-stak|"
            r"cpuminer|minerd|ccminer|nbminer|lolminer|"
            r"t-rex-miner|t-rex|phoenixminer|teamredminer|"
            r"gminer|nanominer|excavator|rigel|bzminer)",
            re.I,
        )

        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            cmdline_lower = cmdline.lower()

            legacy_match = re.search(xmr_address_re, cmdline) or any(
                xmr_string in cmdline_lower for xmr_string in xmr_strings
            )

            extended_match = (
                extended_xmr_address_re.search(cmdline)
                or (
                    extended_stratum_re.search(cmdline)
                    and (miner_re.search(cmdline) or pool_argument_re.search(cmdline))
                )
                or (miner_re.search(cmdline) and pool_argument_re.search(cmdline))
            )

            if legacy_match or extended_match:
                self.data.append({"command": cmdline})
                ret = True

        return ret

