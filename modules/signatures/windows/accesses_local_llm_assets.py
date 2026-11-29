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


class AccessesLocalLLMAssets(Signature):
    name = "accesses_local_llm_assets"
    description = "Accesses local LLM model files or Hugging Face model-cache artefacts"
    severity = 2
    categories = ["discovery", "infostealer"]
    authors = ["bartblaze"]
    minimum = "1.2"
    ttps = ["T1005"]

    def run(self):
        indicators = (
            # Quantized/local model formats
            r".*\.gguf$",
            r".*\.ggml$",
            r".*\.safetensors$",

            # Hugging Face Hub cache directories and model
            r".*\\\.cache\\huggingface\\hub\\.*",
            r".*\\huggingface\\hub\\models--.*",
            r".*\\huggingface\\transformers\\.*",
            r".*\\HF_HOME\\.*",

            # Common locations used by local model runners.
            r".*\\\.ollama\\models\\.*",
            r".*\\AppData\\Local\\Ollama\\.*",
            r".*\\AppData\\Roaming\\LM Studio\\models\\.*",
            r".*\\\.cache\\lm-studio\\.*",
            r".*\\llama\.cpp\\models\\.*",
        )

        pattern = r"(?i)(%s)" % "|".join(indicators)
        matches = self.check_file(pattern=pattern, regex=True, all=True)

        if matches:
            self.data.extend([{"file": match} for match in matches])

        return bool(matches)

