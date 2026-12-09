# Copyright (C) 2021 ditekshen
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


class CapturesScreenshot(Signature):
    name = "captures_screenshot"
    description = "Captures screenshot data to disk or memory"
    severity = 3
    confidence = 70
    categories = ["infostealer", "rat"]
    authors = ["ditekshen", "bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1113"]
    mbcs = ["E1113"]

    filter_apinames = {
        "LdrGetProcedureAddress",
        "BitBlt",
        "GetDIBits",
        "GdipCreateBitmapFromHBITMAP",
        "GdipCreateBitmapFromScan0",
        "GdipSaveImageToFile",
        "GdipSaveImageToStream",
        "NtCreateFile",
        "NtWriteFile",
    }

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.bitblt_srccopy = False
        self.bitmap_processed = False
        self.savesc_disk = False
        self.savesc_mem = False
        self.created_image_files = set()
        self.written_images = set()
        self.resolved_gdiplus_apis = set()

    @staticmethod
    def _is_successful_call(call):
        return "status" not in call or bool(call["status"])

    @staticmethod
    def _is_image_file(filename):
        return filename.lower().endswith((".jpg", ".jpeg", ".png", ".bmp"))

    @staticmethod
    def _integer_value(value):
        try:
            return int(str(value), 0)
        except (TypeError, ValueError):
            return 0

    def _is_write_or_create_intent(self, call):
        desired_access = str(
            self.get_argument(call, "DesiredAccess")
            or self.get_argument(call, "Access")
            or ""
        ).lower()

        create_disposition = str(
            self.get_argument(call, "CreateDisposition")
            or self.get_argument(call, "Disposition")
            or ""
        ).lower()

        desired_access_value = self._integer_value(desired_access)
        create_disposition_value = self._integer_value(create_disposition)

        # GENERIC_WRITE = 0x40000000
        # GENERIC_ALL = 0x10000000
        # FILE_WRITE_DATA = 0x00000002
        if desired_access_value & (0x40000000 | 0x10000000 | 0x00000002):
            return True

        if any(
            value in desired_access
            for value in (
                "generic_write",
                "generic_all",
                "file_write_data",
                "file_append_data",
            )
        ):
            return True

        # FILE_CREATE = 2
        # FILE_OPEN_IF = 3
        # FILE_OVERWRITE = 4
        # FILE_OVERWRITE_IF = 5
        if create_disposition_value in (2, 3, 4, 5):
            return True

        if any(
            value in create_disposition
            for value in (
                "file_create",
                "file_open_if",
                "file_overwrite",
                "file_overwrite_if",
            )
        ):
            return True

        return False

    def on_call(self, call, process):
        if not self._is_successful_call(call):
            return None

        api = call["api"]

        # Dynamic resolution is useful forensic context, but resolving an API
        # alone does not demonstrate that the process captured a screenshot.
        if api == "LdrGetProcedureAddress":
            mod = (self.get_argument(call, "ModuleName") or "").lower()
            func = (self.get_argument(call, "FunctionName") or "").lower()

            if mod == "gdiplus.dll" and func in (
                "gdipcreatebitmapfromhbitmap",
                "gdipcreatebitmapfromscan0",
                "gdipsaveimagetofile",
                "gdipsaveimagetostream",
            ):
                self.resolved_gdiplus_apis.add(func)

        # SRCCOPY is the common raster operation used when copying a screen
        # bitmap into a compatible bitmap or memory device context.
        elif api == "BitBlt":
            rop = self.get_argument(call, "dwRop")

            if rop in (0x00CC0020, "0x00cc0020", "0x00CC0020", 13369376, "13369376"):
                self.bitblt_srccopy = True

                if self.pid:
                    self.mark_call()

        # These APIs are used to retrieve or convert captured bitmap data.
        elif api in (
            "GetDIBits",
            "GdipCreateBitmapFromHBITMAP",
            "GdipCreateBitmapFromScan0",
        ):
            self.bitmap_processed = True

            if self.pid:
                self.mark_call()

        # Serialization to a file indicates a disk-based screenshot path.
        elif api == "GdipSaveImageToFile":
            self.savesc_disk = True

            if self.pid:
                self.mark_call()

        # Serialization to IStream indicates an in-memory screenshot path.
        elif api == "GdipSaveImageToStream":
            self.savesc_mem = True

            if self.pid:
                self.mark_call()

        # Retain NtCreateFile as supporting forensic context. Only record image
        # files where desired access or disposition suggests creation/writing.
        elif api == "NtCreateFile":
            filename = self.get_argument(call, "FileName") or ""

            if self._is_image_file(filename) and self._is_write_or_create_intent(call):
                self.created_image_files.add(filename)

                if self.pid:
                    self.mark_call()

        # Confirm that image data was actually written after GDI+ serialization.
        elif api == "NtWriteFile":
            filename = self.get_argument(call, "HandleName") or ""

            if self._is_image_file(filename):
                self.written_images.add(filename)

                if self.pid:
                    self.mark_call()

        return None

    def on_complete(self):
        screen_capture = self.bitblt_srccopy and self.bitmap_processed

        disk_capture = screen_capture and self.savesc_disk and bool(self.written_images)

        memory_capture = screen_capture and self.savesc_mem

        # Fallback for Capemon versions without direct BitBlt/GDI+ hooks:
        # match dynamic GDI+ screenshot API resolution paired with image creation/write.
        resolved_bitmap = bool(
            self.resolved_gdiplus_apis & {"gdipcreatebitmapfromhbitmap", "gdipcreatebitmapfromscan0"}
        )
        fallback_disk = (
            resolved_bitmap
            and "gdipsaveimagetofile" in self.resolved_gdiplus_apis
            and bool(self.written_images or self.created_image_files)
        )
        fallback_memory = resolved_bitmap and "gdipsaveimagetostream" in self.resolved_gdiplus_apis

        saved_to_disk = disk_capture or fallback_disk
        saved_to_memory = memory_capture or fallback_memory

        if not saved_to_disk and not saved_to_memory:
            return False

        self.data.append(
            {
                "screen_capture": True,
                "saved_to_disk": saved_to_disk,
                "saved_to_memory": saved_to_memory,
            }
        )

        if self.resolved_gdiplus_apis:
            self.data.append(
                {
                    "resolved_gdiplus_apis": sorted(self.resolved_gdiplus_apis),
                }
            )

        for filename in sorted(self.created_image_files):
            self.data.append(
                {
                    "image_file_created_or_opened_for_write": filename,
                }
            )

        for filename in sorted(self.written_images):
            self.data.append({"screenshot_file": filename})

        return True

