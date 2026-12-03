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


class ImageProcessingHarvesting(Signature):
    name = "image_processing_harvesting"
    description = "Reads multiple user image files and processes them through GDI+, potentially for sensitive-data harvesting"
    severity = 1 # needs capemon PR and testing
    confidence = 10 # needs capemon PR and testing
    categories = ["collection", "discovery", "infostealer"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1005", "T1119"]

    filter_apinames = {
        "LdrLoadDll",
        "LdrGetProcedureAddress",
        "NtOpenFile",
        "NtCreateFile",
        "NtReadFile",
        "GdipCreateBitmapFromFile",
        "GdipCreateBitmapFromFileICM",
        "GdipCreateBitmapFromStream",
        "GdipLoadImageFromFile",
        "GdipLoadImageFromStream",
        "GdipBitmapLockBits",
        "GdipBitmapGetPixel",
    }

    IMAGE_EXTS = (
        ".bmp",
        ".gif",
        ".jpg",
        ".jpeg",
        ".png",
        ".tif",
        ".tiff",
        ".webp",
        ".wmf",
    )

    GDIPLUS_READ_FUNCS = {
        "gdipcreatebitmapfromfile",
        "gdipcreatebitmapfromfileicm",
        "gdipcreatebitmapfromstream",
        "gdiploadimagefromfile",
        "gdiploadimagefromstream",
        "gdipbitmaplockbits",
        "gdipbitmapgetpixel",
    }

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.gdiplus_loaded = False
        self.resolved_gdiplus_apis = set()
        self.called_gdiplus_apis = set()
        self.scanned_images = set()

        self.user_image_path = re.compile(
            r".*\\users\\[^\\]+\\(?:desktop|documents|downloads|pictures)\\.*",
            re.I,
        )

    @staticmethod
    def _is_successful_call(call):
        return "status" not in call or bool(call["status"])

    def _is_target_image(self, filepath):
        if not filepath:
            return False

        filepath = filepath.lower()

        return (
            filepath.endswith(self.IMAGE_EXTS)
            and self.user_image_path.match(filepath) is not None
        )

    def _track_image(self, filepath):
        if not self._is_target_image(filepath):
            return

        self.scanned_images.add(filepath)

        if self.pid and len(self.scanned_images) <= 15:
            self.mark_call()

    def on_call(self, call, process):
        if not self._is_successful_call(call):
            return None

        api = call["api"]

        if api == "LdrLoadDll":
            filename = (self.get_argument(call, "FileName") or "").lower()

            if "gdiplus.dll" in filename:
                self.gdiplus_loaded = True

                if self.pid:
                    self.mark_call()

        elif api == "LdrGetProcedureAddress":
            mod = (self.get_argument(call, "ModuleName") or "").lower()
            func = (self.get_argument(call, "FunctionName") or "").lower()

            if "gdiplus" in mod and func in self.GDIPLUS_READ_FUNCS:
                self.gdiplus_loaded = True
                self.resolved_gdiplus_apis.add(func)

                if self.pid:
                    self.mark_call()

        # These branches will become active when Capemon emits direct GDI+
        # API telemetry. Their presence does not cause an error on older
        # Capemon versions that do not hook these APIs.
        elif api in (
            "GdipCreateBitmapFromFile",
            "GdipCreateBitmapFromFileICM",
            "GdipCreateBitmapFromStream",
            "GdipLoadImageFromFile",
            "GdipLoadImageFromStream",
            "GdipBitmapLockBits",
            "GdipBitmapGetPixel",
        ):
            self.gdiplus_loaded = True
            self.called_gdiplus_apis.add(api.lower())

            if self.pid:
                self.mark_call()

        # NtReadFile confirms actual file content was read. NtOpenFile and
        # NtCreateFile alone are not counted because they can represent writes,
        # metadata queries, or unsuccessful/unused handles.
        elif api == "NtReadFile":
            filepath = self.get_argument(call, "HandleName") or ""
            self._track_image(filepath)

        return None

    def on_complete(self):
        # Higher-confidence path once direct GDI+ API telemetry is available.
        if self.called_gdiplus_apis and len(self.scanned_images) >= 3:
            self.data.append(
                {
                    "gdiplus_apis": sorted(self.called_gdiplus_apis),
                }
            )
            self.data.append(
                {
                    "sample_images_scanned": sorted(self.scanned_images)[:10],
                }
            )
            return True

        # Fallback for dynamic/manual resolution and older Capemon versions:
        # GDI+ loaded or resolved + aggressive reading of five or more user
        # images across supported formats.
        if self.gdiplus_loaded and len(self.scanned_images) >= 5:
            if self.resolved_gdiplus_apis:
                self.data.append(
                    {
                        "resolved_gdiplus_apis": sorted(self.resolved_gdiplus_apis),
                    }
                )

            self.data.append(
                {
                    "sample_images_scanned": sorted(self.scanned_images)[:10],
                }
            )
            return True

        return False

