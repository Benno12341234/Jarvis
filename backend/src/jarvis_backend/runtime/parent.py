"""Minimal parent-process liveness checks without third-party dependencies."""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

_SYNCHRONIZE = 0x00100000
_WAIT_TIMEOUT = 0x00000102


def is_process_alive(process_id: int) -> bool:
    """Return whether a Windows process can still be observed as running."""

    if os.name != "nt":
        try:
            os.kill(process_id, 0)
        except OSError:
            return False
        return True

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    open_process = kernel32.OpenProcess
    open_process.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    open_process.restype = wintypes.HANDLE
    wait_for_single_object = kernel32.WaitForSingleObject
    wait_for_single_object.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    wait_for_single_object.restype = wintypes.DWORD
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    close_handle.restype = wintypes.BOOL

    handle = open_process(_SYNCHRONIZE, False, process_id)
    if not handle:
        return False
    try:
        return bool(wait_for_single_object(handle, 0) == _WAIT_TIMEOUT)
    finally:
        close_handle(handle)
