"""Native desktop notifications for the PC version (Android uses the flet_bg extension).

Windows only, no extra packages: the app adds a notification-area (tray) icon and
shows its notifications as balloons, which Windows 10/11 displays as normal toasts
under the app's name ("Secure Chat", registered for this user under
HKCU\\Software\\Classes\\AppUserModelId). A click on the notification, or on the
tray icon, is reported back through on_click(tag) so the app can bring its window
to the front and open the conversation.

Everything runs in-process with ctypes: a hidden window on its own thread owns
the tray icon and receives the click messages. Title and body are plain strings
copied into the balloon; nothing is interpreted.
"""
import ctypes
import os
import queue
import sys
import threading
from ctypes import wintypes
from typing import Callable, Optional

APP_ID = "AES.SecureChat"
APP_NAME = "Secure Chat"


def supported() -> bool:
    return sys.platform == "win32"


if supported():
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT), ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON), ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR), ("hIconSm", wintypes.HICON),
        ]

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256), ("uVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD), ("guidItem", GUID), ("hBalloonIcon", wintypes.HICON),
        ]

    _user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.DefWindowProcW.restype = LRESULT
    _user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    _user32.RegisterClassExW.restype = wintypes.ATOM
    _user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    _user32.CreateWindowExW.restype = wintypes.HWND
    _user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    _user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPVOID]
    _user32.LoadIconW.restype = wintypes.HICON
    _user32.DestroyWindow.argtypes = [wintypes.HWND]
    _user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                                   ctypes.c_int, ctypes.c_int, wintypes.UINT]
    _user32.LoadImageW.restype = wintypes.HANDLE
    _user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    _user32.AllowSetForegroundWindow.argtypes = [wintypes.DWORD]
    _shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    _shell32.Shell_NotifyIconW.restype = wintypes.BOOL
    _shell32.ExtractIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT]
    _shell32.ExtractIconW.restype = wintypes.HICON
    _kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetModuleHandleW.restype = wintypes.HMODULE

NIM_ADD, NIM_MODIFY, NIM_DELETE, NIM_SETVERSION = 0, 1, 2, 4
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO, NIF_SHOWTIP = 0x1, 0x2, 0x4, 0x10, 0x80
NIIF_RESPECT_QUIET_TIME = 0x80
NIIF_USER, NIIF_LARGE_ICON = 0x4, 0x20
IMAGE_ICON, LR_LOADFROMFILE = 1, 0x10
SM_CXICON, SM_CXSMICON = 11, 49
NOTIFYICON_VERSION_4 = 4
WM_APP = 0x8000
WM_TRAY = WM_APP + 1          # tray icon / balloon events
WM_SHOW = WM_APP + 2          # "a notification is queued"
WM_QUIT_TRAY = WM_APP + 3
WM_LBUTTONUP = 0x0202
NIN_SELECT = 0x0400
NIN_KEYSELECT = 0x0401
NIN_BALLOONUSERCLICK = 0x0405
ASFW_ANY = 0xFFFFFFFF


def window_icon() -> Optional[str]:
    """Path of the app logo .ico for the window/taskbar icon (None if missing)."""
    path = _asset("logo.ico")
    return path if os.path.exists(path) else None


def _asset(name: str) -> str:
    """assets/<name> next to the sources, or inside the PyInstaller bundle."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, "assets", name)


def _stable_logo() -> Optional[str]:
    """Copies the logo to %LOCALAPPDATA%\\AES so the registered path survives moving
    or deleting the app folder (Windows reads it whenever it draws a toast)."""
    src = _asset("logo.png")
    if not os.path.exists(src):
        return None
    try:
        folder = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "AES")
        os.makedirs(folder, exist_ok=True)
        dst = os.path.join(folder, "logo.png")
        with open(src, "rb") as f:
            data = f.read()
        if not os.path.exists(dst) or open(dst, "rb").read() != data:
            with open(dst, "wb") as f:
                f.write(data)
        return dst
    except OSError:
        return src


def _register_app_name():
    """Names the toasts "Secure Chat" with the app logo, instead of the executable's."""
    try:
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{APP_ID}") as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
            logo = _stable_logo()
            if logo:
                winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, logo)
        _shell32.SetCurrentProcessExplicitAppUserModelID(ctypes.c_wchar_p(APP_ID))
    except Exception:
        pass  # toasts then carry the executable's name and icon


class Notifier:
    """Tray icon + balloon notifications on a dedicated thread."""

    def __init__(self, on_click: Optional[Callable[[Optional[str]], None]] = None):
        self.on_click = on_click
        self._pending: "queue.Queue[tuple]" = queue.Queue()
        self._hwnd = None
        self._ready = threading.Event()
        self._last_tag: Optional[str] = None
        self._balloon_icon = None
        self.error = ""
        threading.Thread(target=self._run, name="tray-notifier", daemon=True).start()
        self._ready.wait(5)

    # ------------------------------------------------------------- public API
    def show(self, title: str, body: str, tag: Optional[str] = None) -> bool:
        if not self._hwnd:
            return False
        self._pending.put((title, body, tag))
        return bool(_user32.PostMessageW(self._hwnd, WM_SHOW, 0, 0))

    def close(self):
        if self._hwnd:
            _user32.PostMessageW(self._hwnd, WM_QUIT_TRAY, 0, 0)

    # ------------------------------------------------------------- window thread
    def _nid(self) -> "NOTIFYICONDATAW":
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        return nid

    def _icon(self, size: int):
        """The app logo at size x size; else the executable's icon; else the Windows default."""
        ico = _asset("logo.ico")
        if os.path.exists(ico):
            icon = _user32.LoadImageW(None, ico, IMAGE_ICON, size, size, LR_LOADFROMFILE)
            if icon:
                return icon
        exe = sys.executable
        icon = _shell32.ExtractIconW(_kernel32.GetModuleHandleW(None), exe, 0) if os.path.exists(exe) else None
        if not icon or icon == 1:
            icon = _user32.LoadIconW(None, ctypes.c_void_p(32512))  # IDI_APPLICATION
        return icon

    def _run(self):
        try:
            _register_app_name()
            hinst = _kernel32.GetModuleHandleW(None)
            self._proc = WNDPROC(self._wndproc)   # keep a reference for the callback
            cls = WNDCLASSEXW()
            cls.cbSize = ctypes.sizeof(WNDCLASSEXW)
            cls.lpfnWndProc = self._proc
            cls.hInstance = hinst
            cls.lpszClassName = f"AesTrayNotifier{os.getpid()}"
            if not _user32.RegisterClassExW(ctypes.byref(cls)):
                raise ctypes.WinError(ctypes.get_last_error())
            self._hwnd = _user32.CreateWindowExW(0, cls.lpszClassName, APP_NAME, 0, 0, 0, 0, 0,
                                                 None, None, hinst, None)
            if not self._hwnd:
                raise ctypes.WinError(ctypes.get_last_error())
            nid = self._nid()
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP
            nid.uCallbackMessage = WM_TRAY
            nid.hIcon = self._icon(_user32.GetSystemMetrics(SM_CXSMICON) or 16)
            self._balloon_icon = self._icon(_user32.GetSystemMetrics(SM_CXICON) or 32)
            nid.szTip = APP_NAME
            if not _shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
                raise OSError("Shell_NotifyIcon(NIM_ADD) failed")
            nid.uVersion = NOTIFYICON_VERSION_4
            _shell32.Shell_NotifyIconW(NIM_SETVERSION, ctypes.byref(nid))
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            self._hwnd = None
            self._ready.set()
            return
        self._ready.set()
        msg = wintypes.MSG()
        while _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            _user32.TranslateMessage(ctypes.byref(msg))
            _user32.DispatchMessageW(ctypes.byref(msg))

    def _show_pending(self):
        while True:
            try:
                title, body, tag = self._pending.get_nowait()
            except queue.Empty:
                return
            nid = self._nid()
            nid.uFlags = NIF_INFO
            nid.szInfoTitle = title[:63]
            nid.szInfo = (body or " ")[:255]
            nid.dwInfoFlags = NIIF_RESPECT_QUIET_TIME
            if self._balloon_icon:                 # the logo inside the notification
                nid.hBalloonIcon = self._balloon_icon
                nid.dwInfoFlags |= NIIF_USER | NIIF_LARGE_ICON
            self._last_tag = tag
            _shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _clicked(self, tag: Optional[str]):
        # The click gives this process the right to change the foreground window;
        # pass it on so the Flet window (another process) can come to the front.
        _user32.AllowSetForegroundWindow(ASFW_ANY)
        if self.on_click:
            try:
                self.on_click(tag)
            except Exception:
                pass

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAY:
            event = lparam & 0xFFFF
            if event == NIN_BALLOONUSERCLICK:
                self._clicked(self._last_tag)
            elif event in (NIN_SELECT, NIN_KEYSELECT, WM_LBUTTONUP):
                self._clicked(None)
            return 0
        if msg == WM_SHOW:
            self._show_pending()
            return 0
        if msg == WM_QUIT_TRAY:
            _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid()))
            _user32.DestroyWindow(hwnd)
            _user32.PostQuitMessage(0)
            return 0
        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)
