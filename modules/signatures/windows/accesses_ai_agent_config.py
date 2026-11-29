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


class AccessesAIAgentConfig(Signature):
    name = "accesses_ai_agent_config"
    description = "Accesses local AI-agent, MCP, or LLM-provider config or credential artefacts"
    severity = 3
    categories = ["infostealer", "credential_access"]
    authors = ["bartblaze"]
    minimum = "1.2"
    ttps = ["T1005"]

    def run(self):
        indicators = (
            # Claude
            r".*\\\.claude\.json$",
            r".*\\\.claude\\settings\.json$",
            r".*\\\.claude\\settings\.local\.json$",
            r".*\\\.claude\\.*\.json$",
            r".*\\AppData\\Roaming\\Claude\\.*",
            r".*\\AppData\\Local\\Anthropic\\Claude\\.*",
            r".*\\claude_desktop_config\.json$",

            # Codex
            r".*\\\.codex\\auth\.json$",
            r".*\\\.codex\\config\.toml$",
            r".*\\\.codex\\.*\.json$",
            r".*\\\.codex\\.*\.toml$",

            # Gemini
            r".*\\\.gemini\\oauth_creds\.json$",
            r".*\\\.gemini\\settings\.json$",
            r".*\\\.gemini\\.*\.json$",

            # Cursor
            r".*\\AppData\\Roaming\\Cursor\\User\\settings\.json$",
            r".*\\AppData\\Roaming\\Cursor\\User\\globalStorage\\state\.vscdb$",
            r".*\\AppData\\Roaming\\Cursor\\User\\globalStorage\\.*",
            r".*\\\.cursor\\mcp\.json$",
            r".*\\\.cursor\\.*\.json$",

            # Windsurf / Codeium
            r".*\\AppData\\Roaming\\Windsurf\\User\\settings\.json$",
            r".*\\AppData\\Roaming\\Windsurf\\User\\globalStorage\\state\.vscdb$",
            r".*\\AppData\\Roaming\\Windsurf\\User\\globalStorage\\.*",
            r".*\\\.codeium\\.*",
            r".*\\\.windsurf\\.*",

            # Cline, Roo Code, Kilo Code, Continue, and OpenCode
            r".*\\\.cline\\.*",
            r".*\\\.roo\\.*",
            r".*\\\.roo-code\\.*",
            r".*\\\.kilocode\\.*",
            r".*\\\.continue\\config\.(json|yaml|yml)$",
            r".*\\\.continue\\.*",
            r".*\\\.config\\opencode\\.*",
            r".*\\AppData\\Roaming\\opencode\\.*",

            # Aider and common local AI tooling (e.g. OLLAMA)
            r".*\\\.aider\.conf\.yml$",
            r".*\\\.aider\.conf\.yaml$",
            r".*\\\.aider\\.*",
            r".*\\\.ollama\\.*",
            r".*\\\.lmstudio\\.*",
            r".*\\AppData\\Roaming\\LM Studio\\.*",

            # MCP config files, these may FP, to finetune if needed
            r".*\\mcp_settings\.json$",
            r".*\\mcp_config\.(json|yaml|yml)$",
        )

        pattern = r"(?i)(%s)" % "|".join(indicators)
        matches = self.check_file(pattern=pattern, regex=True, all=True)

        if matches:
            self.data.extend([{"file": match} for match in matches])

        return bool(matches)

