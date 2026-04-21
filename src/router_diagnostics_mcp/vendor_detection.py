from __future__ import annotations

import re

from .models import Vendor


class VendorDetector:
    _cisco_patterns = (
        re.compile(r"%[A-Z0-9_-]+-\d-"),
        re.compile(r"\b(?:Cisco IOS|IPACCESSLOGP|CPUHOG|CONFIG_I|Dialer\d+)\b", re.IGNORECASE),
    )
    _yamaha_patterns = (
        re.compile(r"\brtx\d+\b", re.IGNORECASE),
        re.compile(r"\bPP\[\d+\]\b"),
        re.compile(r"\bNAT descriptor\b", re.IGNORECASE),
        re.compile(r"\bYamaha\b", re.IGNORECASE),
    )

    def detect(self, raw_message: str) -> Vendor:
        for pattern in self._cisco_patterns:
            if pattern.search(raw_message):
                return Vendor.CISCO
        for pattern in self._yamaha_patterns:
            if pattern.search(raw_message):
                return Vendor.YAMAHA
        return Vendor.UNKNOWN
