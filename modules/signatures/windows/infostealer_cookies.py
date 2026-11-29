# Copyright (C) 2021 bartblaze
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


class CookiesStealer(Signature):
    name = "infostealer_cookies"
    description = "Accesses a browser cookie store, possibly for information gathering"
    severity = 3
    categories = ["infostealer", "credential_access"]
    authors = ["bartblaze"]
    minimum = "1.2"
    ttps = ["T1539"]

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)

        self.safe_indicators = (
            "arc.exe",
            "brave.exe",
            "centbrowser.exe",
            "chrome.exe",
            "chromium.exe",
            "dragon.exe",
            "iridium.exe",
            "msedge.exe",
            "opera.exe",
            "opera_gx.exe",
            "slimjet.exe",
            "thorium.exe",
            "vivaldi.exe",
            "yandex.exe",
            "firefox.exe",
            "librewolf.exe",
            "palemoon.exe",
            "waterfox.exe",
            "acrobat.exe",
            "excel.exe",
            "winword.exe",
            "iexplore.exe",
        )

    def run(self):
        target = self.results.get("target", {}).get("file", {})
        target_name = target.get("name", "").lower()

        if target_name in self.safe_indicators:
            return False

        indicators = (
            # Google Chrome and Chromium
            r".*\\Chromium\\User Data\\.*\\Cookies$",
            r".*\\Google\\Chrome\\User Data\\.*\\Cookies$",
            r".*\\Google\\Chrome Beta\\User Data\\.*\\Cookies$",
            r".*\\Google\\Chrome Dev\\User Data\\.*\\Cookies$",
            r".*\\Google\\Chrome SxS\\User Data\\.*\\Cookies$",

            # MS Edge
            r".*\\Microsoft\\Edge\\User Data\\.*\\Cookies$",
            r".*\\Microsoft\\Edge Beta\\User Data\\.*\\Cookies$",
            r".*\\Microsoft\\Edge Dev\\User Data\\.*\\Cookies$",
            r".*\\Microsoft\\Edge SxS\\User Data\\.*\\Cookies$",
            r".*\\Packages\\.*MicrosoftEdge.*\\AC\\.*\\Cookies$",

            # Mozilla Firefox et al
            r".*\\Mozilla\\Firefox\\Profiles\\.*\\cookies\.sqlite$",
            r".*\\Waterfox\\Profiles\\.*\\cookies\.sqlite$",
            r".*\\LibreWolf\\Profiles\\.*\\cookies\.sqlite$",
            r".*\\Pale Moon\\Profiles\\.*\\cookies\.sqlite$",

            # Brave
            r".*\\Brave-Browser\\User Data\\.*\\Cookies$",
            r".*\\Brave-Browser-Beta\\User Data\\.*\\Cookies$",
            r".*\\Brave-Browser-Nightly\\User Data\\.*\\Cookies$",

            # Opera
            r".*\\Opera Software\\Opera Stable\\Cookies$",
            r".*\\Opera Software\\Opera GX Stable\\Cookies$",
            r".*\\Opera Software\\Opera Beta\\Cookies$",
            r".*\\Opera Software\\Opera Developer\\Cookies$",

            # Other Chromium-derived browsers
            r".*\\Vivaldi\\User Data\\.*\\Cookies$",
            r".*\\Arc\\User Data\\.*\\Cookies$",
            r".*\\Thorium\\User Data\\.*\\Cookies$",
            r".*\\Iridium\\User Data\\.*\\Cookies$",
            r".*\\CentBrowser\\User Data\\.*\\Cookies$",
            r".*\\Slimjet\\User Data\\.*\\Cookies$",
            r".*\\Comodo\\Dragon\\User Data\\.*\\Cookies$",
            r".*\\Yandex\\YandexBrowser\\User Data\\.*\\Cookies$",
            r".*\\UCBrowser\\User Data_i18n\\.*\\Cookies(?:\.\d+)?$",

            # Safari and legacy Windows / Internet Explorer stores
            r".*\\Apple Computer\\Safari\\Cookies\\Cookies\.binarycookies$",
            r".*\\Microsoft\\Windows\\INetCookies$",
            r".*\\Microsoft\\Windows\\Cookies$",
        )

        pattern = r"(?i)(%s)" % "|".join(indicators)
        matches = self.check_file(pattern=pattern, regex=True, all=True)

        if matches:
            self.data.extend([{"file": match} for match in matches])

        return bool(matches)

