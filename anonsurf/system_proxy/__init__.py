import os
import sys

from ..controller.controller import Tor

if sys.platform == "win32":
    from ctypes import (
        POINTER,
        Structure,
        Union,
        byref,
        c_ulong,
        create_unicode_buffer,
        sizeof,
        windll,
    )
    from ctypes.wintypes import BOOL, DWORD, FILETIME, LPVOID, WCHAR

    LPWSTR = POINTER(WCHAR)
    HINTERNET = LPVOID

    INTERNET_PER_CONN_FLAGS = 1
    INTERNET_PER_CONN_PROXY_SERVER = 2
    INTERNET_PER_CONN_PROXY_BYPASS = 3
    INTERNET_OPTION_REFRESH = 37
    INTERNET_OPTION_SETTINGS_CHANGED = 39
    INTERNET_OPTION_PER_CONNECTION_OPTION = 75

    PROXY_TYPE_DIRECT = 1
    PROXY_TYPE_PROXY = 2

    class INTERNET_PER_CONN_OPTION(Structure):
        class Value(Union):
            _fields_ = [
                ("dwValue", DWORD),
                ("pszValue", LPWSTR),
                ("ftValue", FILETIME),
            ]

        _fields_ = [
            ("dwOption", DWORD),
            ("Value", Value),
        ]

    class INTERNET_PER_CONN_OPTION_LIST(Structure):
        _fields_ = [
            ("dwSize", DWORD),
            ("pszConnection", LPWSTR),
            ("dwOptionCount", DWORD),
            ("dwOptionError", DWORD),
            ("pOptions", POINTER(INTERNET_PER_CONN_OPTION)),
        ]


def set_windows_system_proxy(ip: str, socks_port: int, enabled: bool = True, http_port: int = None):
    if sys.platform != "win32":
        return True

    if enabled:
        if http_port:
            proxy_str = f"http={ip}:{http_port};https={ip}:{http_port};socks={ip}:{socks_port}"
        else:
            proxy_str = f"socks={ip}:{socks_port}"
        setting = create_unicode_buffer(proxy_str)
        bypass = create_unicode_buffer("<local>;localhost;127.*;10.*;172.16.*;192.168.*")
        flag_val = PROXY_TYPE_PROXY
    else:
        setting = create_unicode_buffer("")
        bypass = create_unicode_buffer("")
        flag_val = PROXY_TYPE_DIRECT

    InternetSetOption = windll.wininet.InternetSetOptionW
    InternetSetOption.argtypes = [HINTERNET, DWORD, LPVOID, DWORD]
    InternetSetOption.restype = BOOL

    Option = (INTERNET_PER_CONN_OPTION * 3)()
    nSize = c_ulong(sizeof(INTERNET_PER_CONN_OPTION_LIST))

    Option[0].dwOption = INTERNET_PER_CONN_FLAGS
    Option[0].Value.dwValue = flag_val

    Option[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER
    Option[1].Value.pszValue = setting

    Option[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS
    Option[2].Value.pszValue = bypass

    List = INTERNET_PER_CONN_OPTION_LIST()
    List.dwSize = sizeof(INTERNET_PER_CONN_OPTION_LIST)
    List.pszConnection = None
    List.dwOptionCount = 3
    List.dwOptionError = 0
    List.pOptions = Option

    InternetSetOption(None, INTERNET_OPTION_PER_CONNECTION_OPTION, byref(List), nSize)
    InternetSetOption(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
    InternetSetOption(None, INTERNET_OPTION_REFRESH, None, 0)

    return True


def set_system_proxy(tor: Tor, enabled: bool):
    """
    Sets or clears system proxy settings (Windows Internet Options & Environment Variables).
    """
    env_keys = [
        "HTTP_PROXY", "HTTPS_PROXY", "SOCKS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "socks_proxy", "all_proxy",
    ]

    if not enabled:
        for k in env_keys:
            os.environ.pop(k, None)
        if sys.platform == "win32":
            return set_windows_system_proxy("", 0, enabled=False)
        return True
    else:
        http_p = getattr(tor, "http_tunnel_port", 10083)
        socks_p = getattr(tor, "port", 10080)

        os.environ["HTTP_PROXY"] = f"http://127.0.0.1:{http_p}"
        os.environ["HTTPS_PROXY"] = f"http://127.0.0.1:{http_p}"
        os.environ["SOCKS_PROXY"] = f"socks5://127.0.0.1:{socks_p}"
        os.environ["ALL_PROXY"] = f"socks5://127.0.0.1:{socks_p}"

        if sys.platform == "win32":
            return set_windows_system_proxy("127.0.0.1", socks_p, enabled=True, http_port=http_p)
        return True
