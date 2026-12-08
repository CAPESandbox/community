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


class BrowserLocalTlsInterception(Signature):
    name = "browser_local_tls_interception"
    description = "Installs a trusted root certificate and configures a browser or system proxy"
    severity = 3
    confidence = 80
    categories = ["network", "browser"]
    authors = ["bartblaze"]
    minimum = "1.2"
    evented = True
    ttps = ["T1112", "T1557"]
    references = [
        "https://www.withsecure.com/en/resources-hub/w-labs/weevilproxy/",
    ]

    filter_apinames = set(
        [
            "CertOpenStore",
            "CertOpenSystemStoreA",
            "CertOpenSystemStoreW",
            "CertAddCertificateContextToStore",
            "CertAddEncodedCertificateToStore",
            "CryptUIWizImport",
            "NtSetValueKey",
            "RegSetValueA",
            "RegSetValueW",
            "RegSetValueExA",
            "RegSetValueExW",
        ]
    )

    certificate_apis = set(
        [
            "CertAddCertificateContextToStore",
            "CertAddEncodedCertificateToStore",
            "CryptUIWizImport",
        ]
    )

    registry_apis = set(
        [
            "NtSetValueKey",
            "RegSetValueA",
            "RegSetValueW",
            "RegSetValueExA",
            "RegSetValueExW",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)

        self.root_store_handles = set()
        self.certificate_processes = set()
        self.proxy_processes = set()
        self.proxy_hide_processes = set()

        self.certificate_apis_seen = {}
        self.proxy_values = {}
        self.proxy_hide_values = {}

    @staticmethod
    def _get_process_id(process):
        pid = process.get("process_id") or process.get("pid")
        return str(pid) if pid else ""

    @staticmethod
    def _return_handle(call):
        handle = call.get("return")
        return str(handle).strip() if handle is not None else ""

    def _get_argument_values(self, call, arguments):
        values = set()

        for argument in arguments:
            value = self.get_argument(call, argument)
            if value is not None and str(value).strip():
                values.add(str(value).strip())

        return values

    @staticmethod
    def _is_root_store(values):
        for value in values:
            value_lower = value.lower().strip()

            if value_lower in (
                "root",
                "trusted root certification authorities",
            ):
                return True

            if "\\root" in value_lower:
                return True

        return False

    def _certificate_store_handle(self, call):
        for argument in (
            "CertStore",
            "hCertStore",
            "StoreHandle",
        ):
            value = self.get_argument(call, argument)
            if value is not None and str(value).strip():
                return str(value).strip()

        return ""

    def _get_registry_details(self, call):
        return self._get_argument_values(
            call,
            (
                "FullName",
                "KeyHandle",
                "SubKey",
                "ValueName",
                "Buffer",
                "Data",
            ),
        )

    @staticmethod
    def _root_cert_registry_write(registry_values):
        registry_data = " ".join(registry_values).lower()

        return (
            "\\software\\microsoft\\systemcertificates\\root\\certificates\\" in registry_data
            or "\\software\\microsoft\\systemcertificates\\authroot\\certificates\\" in registry_data
            or "\\software\\microsoft\\enterprisecertificates\\root\\certificates\\" in registry_data
        )

    @staticmethod
    def _proxy_configuration_values(registry_values):
        registry_data = " ".join(registry_values).lower()

        if "\\software\\microsoft\\windows\\currentversion\\internet settings" not in registry_data:
            return set()

        proxy_values = (
            "proxyenable",
            "proxyserver",
            "proxyoverride",
            "autoconfigurl",
        )

        return set(value for value in proxy_values if value in registry_data)

    @staticmethod
    def _proxy_hide_values(registry_values):
        registry_data = " ".join(registry_values).lower()

        if "\\software\\microsoft\\windows\\currentversion\\policies\\explorer" not in registry_data:
            return set()

        if "settingspagevisibility" not in registry_data:
            return set()

        if "hide:network-proxy" not in registry_data:
            return set()

        return set(["hide:network-proxy"])

    def on_call(self, call, process):
        if not call["status"]:
            return None

        pid = self._get_process_id(process)
        if not pid:
            return None

        api = call["api"]

        if api in (
            "CertOpenStore",
            "CertOpenSystemStoreA",
            "CertOpenSystemStoreW",
        ):
            store_values = self._get_argument_values(
                call,
                (
                    "StoreName",
                    "SystemStore",
                    "szSubsystemProtocol",
                    "pvPara",
                    "Para",
                ),
            )
            store_handle = self._return_handle(call)

            if store_handle and self._is_root_store(store_values):
                self.root_store_handles.add((pid, store_handle))

            return None

        if api in self.certificate_apis:
            certificate_values = self._get_argument_values(
                call,
                (
                    "StoreName",
                    "SystemStore",
                    "CertStore",
                    "hCertStore",
                    "StoreHandle",
                    "pvPara",
                    "Para",
                ),
            )
            store_handle = self._certificate_store_handle(call)

            root_store = self._is_root_store(certificate_values)

            if store_handle and (pid, store_handle) in self.root_store_handles:
                root_store = True

            if root_store:
                self.certificate_processes.add(pid)
                self.certificate_apis_seen.setdefault(pid, set()).add(api)

            return None

        if api in self.registry_apis:
            registry_values = self._get_registry_details(call)

            if self._root_cert_registry_write(registry_values):
                self.certificate_processes.add(pid)
                self.certificate_apis_seen.setdefault(pid, set()).add(api)

            proxy_values = self._proxy_configuration_values(registry_values)
            if proxy_values:
                self.proxy_processes.add(pid)
                self.proxy_values.setdefault(pid, set()).update(proxy_values)

            proxy_hide_values = self._proxy_hide_values(registry_values)
            if proxy_hide_values:
                self.proxy_hide_processes.add(pid)
                self.proxy_hide_values.setdefault(pid, set()).update(proxy_hide_values)

        if pid in self.certificate_processes and pid in self.proxy_processes:
            if self.pid:
                self.mark_call()

        return None

    def on_complete(self):
        ret = False

        for pid in sorted(self.certificate_processes.intersection(self.proxy_processes)):
            ret = True

            for api in sorted(self.certificate_apis_seen.get(pid, set())):
                self.data.append(
                    {
                        "pid": pid,
                        "root_certificate_api": api,
                    }
                )

            for value in sorted(self.proxy_values.get(pid, set())):
                self.data.append(
                    {
                        "pid": pid,
                        "proxy_configuration": value,
                    }
                )

            for value in sorted(self.proxy_hide_values.get(pid, set())):
                self.data.append(
                    {
                        "pid": pid,
                        "proxy_settings_hidden": value,
                    }
                )

        return ret

