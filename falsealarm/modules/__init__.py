"""FalseAlarm Scan Modules"""

from .base import BaseModule
from .cors import CORSModule
from .crawl import CrawlModule
from .dirfuzz import DirFuzzModule
from .dns_enum import DNSEnumModule
from .favicon import FaviconModule
from .graphql import GraphQLModule
from .headers_ssl import HeadersSSLModule
from .httpprobe import HTTPProbeModule
from .js_analysis import JSAnalysisModule
from .nosqli import NoSQLiModule
from .openredirect import OpenRedirectModule
from .portscan import PortScanModule
from .sqli import SQLiModule
from .ssti import SSTIModule
from .subdomain import SubdomainModule
from .techdetect import TechDetectModule
from .vulnscan import VulnScanModule
from .wayback import WaybackModule
from .websocket import WebSocketModule
from .xss import XSSModule

__all__ = [
    "BaseModule",
    "DNSEnumModule",
    "SubdomainModule",
    "HTTPProbeModule",
    "TechDetectModule",
    "HeadersSSLModule",
    "DirFuzzModule",
    "JSAnalysisModule",
    "WaybackModule",
    "CORSModule",
    "PortScanModule",
    "WebSocketModule",
    "VulnScanModule",
    "FaviconModule",
    "GraphQLModule",
    "OpenRedirectModule",
    "SQLiModule",
    "SSTIModule",
    "NoSQLiModule",
    "CrawlModule",
    "XSSModule",
]
