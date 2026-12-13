import asyncio
import base64
from datetime import datetime
import os
import platform
import tempfile
import time
from typing import Optional
import uuid

import flet as ft
import flet_audio as fta
import flet_audio_recorder as far

try:  # Android background service + notifications (local Flet extension)
    from flet_bg import ALERT_ID, MESSAGE_ID, REQUEST_ID, AesBackground
    BG_IMPORT_ERROR = ""
except Exception as _bg_exc:  # e.g. desktop development without the extension installed
    AesBackground = None
    MESSAGE_ID, ALERT_ID, REQUEST_ID = 1001, 1002, 1003
    BG_IMPORT_ERROR = f"{type(_bg_exc).__name__}: {_bg_exc}"

import desktop_notify
from secure_node import (
    DEFAULT_PORT,
    KEY_LEVELS,
    MAX_AUDIO_BYTES,
    MAX_IMAGE_BYTES,
    REQUEST_TIMEOUT,
    Identity,
    Listener,
    SecureNode,
    clean_name,
    device_name,
    discover_hosts,
    benchmark_aes,
    benchmark_rsa,
    local_ips,
)

# Apple-style palette (iOS / macOS light appearance, system colors)
BG = "#F2F2F7"          # systemGroupedBackground
SURFACE = "#F9F9F9"     # navigation / tab / composer bars
CARD = "#FFFFFF"        # grouped cells
FILL = "#E9E9EB"        # incoming bubble, tertiary fill
TRACK = "#E5E5EA"       # progress tracks, segmented background
HAIRLINE = "#C6C6C8"    # separators
TEXT = "#000000"
MUTED = "#8E8E93"       # secondary label
BLUE = "#007AFF"
GREEN = "#34C759"
INDIGO = "#5856D6"
ORANGE = "#FF9500"
RED = "#FF3B30"
TINT_RED = "#FFE5E3"
TOAST_BG = "#1C1C1E"

ICON_PLAY = ft.CupertinoIcons.PLAY_FILL
ICON_PAUSE = ft.CupertinoIcons.PAUSE_FILL

NAME_KEY = "aes_chat.display_name"

DISCOVERABLE_KEY = "aes_chat.discoverable"
MUTED_KEY = "aes_chat.notifications_muted"
CONTACTS_KEY = "aes_chat.contacts"    # identity id -> {"name", "seen"} of devices met before


def identity_path() -> str:
    """App-private file of this device's identity key (FLET_APP_STORAGE_DATA on Android)."""
    base = os.environ.get("FLET_APP_STORAGE_DATA") or os.path.join(os.path.expanduser("~"), ".aes_chat")
    return os.path.join(base, "identity.json")
RSA_VALUES = [1024, 2048, 3072]
LEVEL_VALUES = [128, 192, 256]
BENCH_VALUES = [256, 1024, 4096]


def _aes_color(bits: Optional[int]) -> str:
    if bits == 256:
        return GREEN
    if bits == 192:
        return BLUE
    if bits == 128:
        return INDIGO
    return MUTED


def _hairline(indent: int = 16) -> ft.Control:
    return ft.Container(height=0.5, bgcolor=HAIRLINE, margin=ft.margin.only(left=indent))


def _icon_tile(icon: str, color: str, size: int = 29) -> ft.Control:
    """Rounded-square glyph like the icons in iOS Settings."""
    return ft.Container(
        width=size,
        height=size,
        border_radius=size * 0.24,
        bgcolor=color,
        alignment=ft.alignment.center,
        content=ft.Icon(icon, size=size * 0.6, color="#FFFFFF"),
    )


def _section(rows: list, header: Optional[str] = None, footer: Optional[ft.Control] = None) -> ft.Control:
    """iOS inset-grouped list section: caps header, white rounded cell group, footer."""
    body: list = []
    for i, row in enumerate(rows):
        if i:
            body.append(_hairline())
        body.append(row)
    controls: list = []
    if header:
        controls.append(
            ft.Container(
                content=ft.Text(header.upper(), size=12, color=MUTED),
                padding=ft.padding.only(left=16, right=16, bottom=6),
            )
        )
    controls.append(
        ft.Container(
            bgcolor=CARD,
            border_radius=10,
            clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
            content=ft.Column(body, spacing=0),
        )
    )
    if footer is not None:
        controls.append(ft.Container(content=footer, padding=ft.padding.only(left=16, right=16, top=6)))
    return ft.Column(controls, spacing=0)


def _cell(content: ft.Control, vertical: int = 11) -> ft.Container:
    return ft.Container(content=content, padding=ft.padding.symmetric(horizontal=16, vertical=vertical))


def _segmented(labels: list, index: int) -> ft.CupertinoSlidingSegmentedButton:
    return ft.CupertinoSlidingSegmentedButton(
        selected_index=index,
        thumb_color=CARD,
        bgcolor=TRACK,
        expand=True,
        controls=[
            ft.Container(
                content=ft.Text(label, size=13, weight=ft.FontWeight.W_500, color=TEXT),
                padding=ft.padding.symmetric(horizontal=6, vertical=5),
            )
            for label in labels
        ],
    )


def _seg_index(e) -> int:
    try:
        return int(e.data)
    except (TypeError, ValueError):
        return int(e.control.selected_index or 0)


def _plain_field(**kwargs) -> ft.TextField:
    """Borderless text field used inside grouped cells."""
    return ft.TextField(
        border=ft.InputBorder.NONE,
        hint_style=ft.TextStyle(color="#C7C7CC"),
        text_size=16,
        dense=True,
        content_padding=ft.padding.symmetric(vertical=4),
        cursor_color=BLUE,
        **kwargs,
    )


MAX_CONVERSATIONS = 8      # simultaneous live conversations; more requests get "busy"
WAITING_STATUSES = ("requesting", "connecting")


def request_notification_id(cid: int) -> int:
    return 2000 + cid % 1000          # must match Notifications.requestId() on Android


def message_notification_id(cid: int) -> int:
    return 3000 + cid % 1000


class Conversation:
    """One chat with one device: its own SecureNode, keys, messages and state.

    status: incoming   (connection arrived, request not read yet; hidden)
            pending    (request waiting for my answer)
            requesting (my request is waiting for the other device)
            connecting (accepted, RSA key exchange running)
            ready | closed
    """

    def __init__(self, cid: int, title: str, chat_list: ft.ListView):
        self.id = cid
        self.title = title
        self.node: Optional[SecureNode] = None
        self.chat_list = chat_list
        self.status = "incoming"
        self.ip = ""
        self.aes_bits: Optional[int] = None
        self.fingerprint = ""
        self.timings: dict = {}
        self.timing_text = "Temps : --"
        self.unread = 0
        self.notified = 0
        self.request_notified = False
        self.preview = ""
        self.updated = time.monotonic()
        self.closed_reason = ""
        self.wait_title = ""
        self.wait_detail = ""
        self.cancelled = False
        self.was_ready = False    # had a secure session: keep it (and its history) when a new one fails
        self.identity = ""        # proven identity id of the other device ("" = unknown / older app)
        self.safety = ""          # safety number (same on both screens)
        self.trust = ""           # "new" | "known" | "changed" | "unverified"
        self.request_note = ""    # what we know about a pending request's device
        self.port = 0             # port I connected to (outgoing conversations)

    @property
    def live(self) -> bool:
        return self.status != "closed"

    def touch(self, preview: Optional[str] = None):
        if preview is not None:
            self.preview = preview
        self.updated = time.monotonic()


async def main(page: ft.Page):
    page.title = "Secure Chat • AES + RSA"
    if not page.web and page.platform == ft.PagePlatform.WINDOWS:
        # Window + taskbar icon: the app logo instead of the Flet client's own icon.
        icon = desktop_notify.window_icon()
        if icon:
            page.window.icon = icon
    page.theme_mode = ft.ThemeMode.LIGHT
    page.bgcolor = BG
    page.padding = 0
    page.theme = ft.Theme(
        color_scheme_seed=BLUE,
        visual_density=ft.VisualDensity.COMPACT,
    )

    loop = asyncio.get_running_loop()
    events: asyncio.Queue = asyncio.Queue()
    conversations: dict[int, Conversation] = {}
    active: Optional[Conversation] = None        # conversation shown in the Chat tab
    next_conversation_id = 0
    current_tab = 0
    benchmark_running = False
    this_device = device_name()
    identity: Optional[Identity] = None
    contacts: dict = {}

    # ---------------------------------------------------------------- Android background mode
    # While a session is open, a foreground service keeps the app (and its TCP
    # connection) alive in the background; incoming messages raise notifications.
    background = (
        AesBackground()
        if AesBackground is not None and page.platform == ft.PagePlatform.ANDROID
        else None
    )
    if background is not None:
        page.overlay.append(background)
    app_in_background = False
    notification_permission_asked = False
    notifications_muted = False
    request_queue: list = []      # Conversations whose request waits for an answer

    async def bg_call(label: str, coro) -> bool:
        """Runs one background-plugin call and logs its outcome in the wire log."""
        try:
            ok = await coro
            detail = background.last_result
        except Exception as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        print(f"[BG] {label} -> {ok} ({detail})", flush=True)
        if ok:
            return ok
        try:  # surface failures in the Sécurité log
            append_wire_item(f"[BG] {label} : {'ok' if ok else 'échec'} ({detail})")
            page.update()
        except Exception:
            pass
        return ok

    def bg_task(label: str, coro):
        page.run_task(bg_call, label, coro)

    async def _keep_alive(title: str, text: str):
        nonlocal notification_permission_asked
        if background is None:
            return
        if not notification_permission_asked:
            notification_permission_asked = True
            await bg_call("permission", background.request_permission())
        # The service runs whenever the app listens, so requests reach it in the background.
        await bg_call("service", background.start_keep_alive(title, text))

    def keep_alive(title: str, text: str):
        if background is not None:
            page.run_task(_keep_alive, title, text)

    def stop_keep_alive():
        if background is not None:
            bg_task("arrêt service", background.stop_keep_alive())

    # PC (desktop window, not a browser session): native Windows notifications.
    desktop_toasts = (
        background is None and not page.web
        and page.platform == ft.PagePlatform.WINDOWS and desktop_notify.supported()
    )

    desktop_notifier: Optional["desktop_notify.Notifier"] = None

    async def bring_window_back(tag: Optional[str]):
        """A click on a PC notification (or on the tray icon): window back in front,
        on the conversation it was about."""
        page.window.minimized = False
        page.update()
        page.window.to_front()
        conv = None
        if tag and tag.isdigit():
            cid = int(tag)
            conv = conversations.get(merged_ids.get(cid, cid))
        if conv is not None:
            show_chat_tab()
            open_conversation(conv)

    def on_desktop_click(tag: Optional[str]):
        # Called on the notifier's thread.
        if not page_closed:
            page.run_task(bring_window_back, tag)

    def desktop_toast(title: str, body: str, conv: Optional["Conversation"] = None):
        nonlocal desktop_notifier
        if desktop_notifier is None:
            desktop_notifier = desktop_notify.Notifier(on_click=on_desktop_click)
            if desktop_notifier.error:
                print(f"[NOTIF] indisponible : {desktop_notifier.error}", flush=True)
        desktop_notifier.show(title, body, str(conv.id) if conv is not None else None)

    def notify_conversation(conv: "Conversation", body: str, alert: bool = False):
        """Background: system notification for this conversation (Android service, or
        Windows toast on PC). Foreground, other conversation open: a short in-app toast."""
        if notifications_muted:
            return
        if app_in_background:
            if background is None and not desktop_toasts:
                return
            title = conv.title
            if not alert:
                conv.notified += 1
                if conv.notified > 1:
                    title = f"{title} · {conv.notified} messages"
            if background is None:
                desktop_toast(title, body[:300], conv)
                return
            bg_task(
                "notification",
                background.notify(title, body[:300], message_notification_id(conv.id), conv.id),
            )
        elif active is not conv or current_tab != 0:
            toast(f"{conv.title} : {body[:80]}", RED if alert else BLUE)

    def notify_request(conv: "Conversation"):
        if notifications_muted or conv.request_notified:
            return
        if background is not None:
            conv.request_notified = True
            bg_task("demande", background.notify_request(conv.id, conv.title))
        elif desktop_toasts:
            conv.request_notified = True
            desktop_toast(conv.title, "souhaite démarrer une conversation chiffrée avec vous.", conv)

    def on_lifecycle(e: ft.AppLifecycleStateChangeEvent):
        # Sync handler: Flet may run it outside the event loop, so use page.run_task.
        nonlocal app_in_background
        if e.state in (ft.AppLifecycleState.PAUSE, ft.AppLifecycleState.HIDE, ft.AppLifecycleState.INACTIVE):
            if not app_in_background:
                for conv in list(request_queue):
                    notify_request(conv)
            app_in_background = True
        elif e.state in (ft.AppLifecycleState.RESUME, ft.AppLifecycleState.SHOW):
            app_in_background = False
            for conv in conversations.values():
                conv.notified = 0
                conv.request_notified = False
            if background is not None:
                bg_task("effacer notifications", background.cancel_notifications())

    page.on_app_lifecycle_state_change = on_lifecycle

    def toast(message: str, accent: str = BLUE):
        page.open(
            ft.SnackBar(
                content=ft.Row(
                    [
                        ft.Icon(ft.CupertinoIcons.CIRCLE_FILL, size=9, color=accent),
                        ft.Text(message, color="#FFFFFF", size=14, expand=True),
                    ],
                    spacing=10,
                ),
                bgcolor=TOAST_BG,
                behavior=ft.SnackBarBehavior.FLOATING,
                shape=ft.RoundedRectangleBorder(radius=14),
                margin=ft.margin.symmetric(horizontal=16, vertical=12),
                duration=2500,
            )
        )

    async def copy_text(value: str, label: str = "Copié"):
        if not value:
            return
        page.set_clipboard(value)
        toast(f"{label} : {value}", GREEN)

    # ------------------------------------------------------------------ shared state helpers
    def new_chat_list() -> ft.ListView:
        return ft.ListView(
            expand=True,
            spacing=4,
            padding=ft.padding.symmetric(horizontal=12, vertical=12),
            auto_scroll=True,
        )

    wire_list = ft.ListView(
        expand=True,
        spacing=5,
        padding=ft.padding.all(12),
        auto_scroll=True,
    )

    # Navigation bar widgets (centered "contact" header like iOS conversations)
    status_dot = ft.Container(width=7, height=7, border_radius=4, bgcolor=MUTED)
    avatar_icon = ft.Icon(ft.CupertinoIcons.LOCK_FILL, color="#FFFFFF", size=17)
    avatar_initials = ft.Text("", size=14, weight=ft.FontWeight.W_600, color="#FFFFFF", visible=False)
    status_label = ft.Text("Déconnecté", size=13, weight=ft.FontWeight.W_600, color=TEXT)
    epoch_label = ft.Text("", size=11, color=MUTED)
    aes_badge_text = ft.Text("AES --", size=11, weight=ft.FontWeight.W_600, color=MUTED)
    aes_badge = ft.Container(
        content=aes_badge_text,
        bgcolor=FILL,
        border_radius=10,
        padding=ft.padding.symmetric(horizontal=8, vertical=2),
    )

    back_btn = ft.IconButton(
        icon=ft.CupertinoIcons.CHEVRON_LEFT,
        icon_color=BLUE,
        icon_size=24,
        tooltip="Conversations",
        visible=False,
    )
    header_fp_btn = ft.IconButton(
        icon=ft.CupertinoIcons.CHECKMARK_SHIELD,
        icon_color=BLUE,
        icon_size=22,
        tooltip="Numéro de sécurité",
        visible=False,
    )
    header_attack_btn = ft.IconButton(
        icon=ft.CupertinoIcons.ANT,
        icon_color=ORANGE,
        icon_size=22,
        tooltip="Simuler une attaque (altérer 1 bit)",
        visible=False,
    )
    header_disconnect_btn = ft.IconButton(
        icon=ft.CupertinoIcons.XMARK_CIRCLE,
        icon_color=RED,
        icon_size=22,
        tooltip="Déconnecter",
        visible=False,
    )

    # ------------------------------------------------------------------ Setup screen (disconnected)
    name_field = _plain_field(
        hint_text=this_device,
        capitalization=ft.TextCapitalization.WORDS,
        expand=True,
    )
    ip_field = _plain_field(
        value="127.0.0.1",
        hint_text="192.168.43.1",
        expand=True,
    )
    port_field = _plain_field(
        value=str(DEFAULT_PORT),
        keyboard_type=ft.KeyboardType.NUMBER,
        expand=True,
    )
    rsa_seg = _segmented([str(v) for v in RSA_VALUES], RSA_VALUES.index(2048))
    rsa_hint = ft.Text(
        "RSA-1024 est rapide sur téléphone ; 2048/3072 offrent plus de sécurité.",
        size=12,
        color=MUTED,
    )
    discoverable_switch = ft.CupertinoSwitch(value=True, active_track_color=GREEN)
    mute_switch = ft.CupertinoSwitch(value=False, active_track_color=GREEN)
    reach_text = ft.Text("Démarrage de l’écoute…", size=12, color=MUTED)
    setup_error_text = ft.Text("", size=13, color=RED, visible=False)
    connect_btn = ft.CupertinoButton(
        color="#FFFFFF",
        disabled_bgcolor="#B4B4B9",
        text="Envoyer une demande",
        bgcolor=BLUE,
        border_radius=12,
        padding=ft.padding.symmetric(vertical=14),
        expand=True,
    )

    def _field_label(text: str) -> ft.Text:
        return ft.Text(text, size=16, color=TEXT, width=96)

    ip_row = ft.Column(
        spacing=0,
        controls=[
            _cell(ft.Row([_field_label("Adresse IP"), ip_field], vertical_alignment=ft.CrossAxisAlignment.CENTER), 6),
            _hairline(),
        ],
    )
    port_row = _cell(ft.Row([_field_label("Port"), port_field], vertical_alignment=ft.CrossAxisAlignment.CENTER), 6)

    # LAN discovery list (join mode): filled by discovery_loop()
    hosts_spinner = ft.CupertinoActivityIndicator(radius=7, color=MUTED, animating=True)
    hosts_col = ft.Column(spacing=0)
    hosts_section = ft.Column(
        spacing=0,
        horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        controls=[
            ft.Container(
                content=ft.Row(
                    [ft.Text("APPAREILS À PROXIMITÉ", size=12, color=MUTED), hosts_spinner],
                    spacing=8,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                padding=ft.padding.only(left=16, bottom=6),
            ),
            ft.Container(
                bgcolor=CARD,
                border_radius=10,
                clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
                content=hosts_col,
            ),
            ft.Container(
                content=ft.Text(
                    "Les appareils visibles sur ce réseau apparaissent automatiquement. "
                    "Touchez-en un pour lui envoyer une demande de connexion.",
                    size=12,
                    color=MUTED,
                ),
                padding=ft.padding.only(left=16, right=16, top=6),
            ),
        ],
    )

    conversations_col = ft.Column(spacing=0)
    conversations_section = ft.Column(
        visible=False,
        spacing=0,
        horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        controls=[
            ft.Container(
                content=ft.Text("CONVERSATIONS", size=12, color=MUTED),
                padding=ft.padding.only(left=16, bottom=6),
            ),
            ft.Container(
                bgcolor=CARD,
                border_radius=10,
                clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
                content=conversations_col,
            ),
        ],
    )

    connection_group = ft.Container(
        bgcolor=CARD,
        border_radius=10,
        clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
        content=ft.Column([ip_row, port_row], spacing=0),
    )

    setup_card = ft.Container(
        expand=True,
        alignment=ft.alignment.top_center,
        content=ft.Column(
            scroll=ft.ScrollMode.AUTO,
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                ft.Container(
                    width=520,
                    padding=ft.padding.symmetric(horizontal=16, vertical=24),
                    content=ft.Column(
                        spacing=22,
                        horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                        controls=[
                            ft.Column(
                                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                                spacing=6,
                                controls=[
                                    ft.Container(
                                        width=64,
                                        height=64,
                                        border_radius=15,
                                        alignment=ft.alignment.center,
                                        gradient=ft.LinearGradient(
                                            begin=ft.alignment.top_center,
                                            end=ft.alignment.bottom_center,
                                            colors=["#5AC8FA", BLUE],
                                        ),
                                        content=ft.Icon(ft.CupertinoIcons.LOCK_FILL, color="#FFFFFF", size=32),
                                    ),
                                    ft.Text(
                                        "Messagerie chiffrée",
                                        size=26,
                                        weight=ft.FontWeight.BOLD,
                                        color=TEXT,
                                        text_align=ft.TextAlign.CENTER,
                                    ),
                                    ft.Text(
                                        "Échange de clé RSA-OAEP · AES-CBC · HMAC",
                                        size=14,
                                        color=MUTED,
                                        text_align=ft.TextAlign.CENTER,
                                    ),
                                ],
                            ),
                            conversations_section,
                            _section(
                                [
                                    _cell(
                                        ft.Row(
                                            [_field_label("Votre nom"), name_field],
                                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                        ),
                                        6,
                                    )
                                ],
                                header="Profil",
                                footer=ft.Text(
                                    "Visible par les appareils du réseau et par votre interlocuteur.",
                                    size=12,
                                    color=MUTED,
                                ),
                            ),
                            _section(
                                [
                                    _cell(
                                        ft.Row(
                                            [
                                                _icon_tile(ft.CupertinoIcons.ANTENNA_RADIOWAVES_LEFT_RIGHT, GREEN),
                                                ft.Text("Visible sur le réseau", size=16, color=TEXT, expand=True),
                                                discoverable_switch,
                                            ],
                                            spacing=12,
                                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                        ),
                                        6,
                                    ),
                                    _cell(
                                        ft.Row(
                                            [
                                                _icon_tile(ft.CupertinoIcons.BELL_SLASH_FILL, RED),
                                                ft.Text("Couper les notifications", size=16, color=TEXT, expand=True),
                                                mute_switch,
                                            ],
                                            spacing=12,
                                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                        ),
                                        6,
                                    ),
                                ],
                                header="Réseau",
                                footer=reach_text,
                            ),
                            hosts_section,
                            ft.Column(
                                spacing=0,
                                controls=[
                                    ft.Container(
                                        content=ft.Text("CONNEXION PAR ADRESSE IP", size=12, color=MUTED),
                                        padding=ft.padding.only(left=16, bottom=6),
                                    ),
                                    connection_group,
                                ],
                            ),
                            _section(
                                [_cell(ft.Row([rsa_seg]), 8)],
                                header="Taille de clé RSA (bits)",
                                footer=rsa_hint,
                            ),
                            ft.Container(content=setup_error_text, padding=ft.padding.symmetric(horizontal=16)),
                            ft.Row([connect_btn]),
                        ],
                    ),
                )
            ],
        ),
    )

    # ------------------------------------------------------------------ Waiting / handshake screen
    waiting_title = ft.Text(
        "Connexion en cours…", size=17, weight=ft.FontWeight.W_600, color=TEXT, text_align=ft.TextAlign.CENTER
    )
    waiting_detail = ft.Text("Initialisation…", size=13, color=MUTED, text_align=ft.TextAlign.CENTER)
    waiting_ips_row = ft.Row(wrap=True, spacing=8, alignment=ft.MainAxisAlignment.CENTER)
    cancel_connect_btn = ft.CupertinoButton(text="Annuler", color=RED)

    waiting_card = ft.Container(
        expand=True,
        visible=False,
        alignment=ft.alignment.center,
        padding=20,
        content=ft.Container(
            width=380,
            bgcolor=CARD,
            border_radius=14,
            padding=ft.padding.only(left=20, right=20, top=24, bottom=8),
            shadow=ft.BoxShadow(blur_radius=24, color="#14000000", offset=ft.Offset(0, 6)),
            content=ft.Column(
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                spacing=12,
                tight=True,
                controls=[
                    ft.CupertinoActivityIndicator(radius=14, color=MUTED),
                    waiting_title,
                    waiting_detail,
                    waiting_ips_row,
                    cancel_connect_btn,
                ],
            ),
        ),
    )

    # ------------------------------------------------------------------ Chat workspace
    closed_banner_text = ft.Text("Session terminée.", size=13, color=TEXT, expand=True)
    new_session_btn = ft.CupertinoButton(
        text="Supprimer",
        color=RED,
        padding=ft.padding.symmetric(horizontal=8, vertical=4),
    )
    closed_banner = ft.Container(
        visible=False,
        bgcolor=CARD,
        border=ft.border.only(bottom=ft.BorderSide(0.5, HAIRLINE)),
        padding=ft.padding.symmetric(horizontal=14, vertical=4),
        content=ft.Row(
            [ft.Icon(ft.CupertinoIcons.INFO_CIRCLE_FILL, color=ORANGE, size=18), closed_banner_text, new_session_btn],
            spacing=10,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        ),
    )

    image_button = ft.IconButton(
        icon=ft.CupertinoIcons.PHOTO,
        icon_color=MUTED,
        icon_size=24,
        disabled=True,
        tooltip="Envoyer une image",
    )
    mic_button = ft.IconButton(
        icon=ft.CupertinoIcons.MIC,
        icon_color=MUTED,
        icon_size=24,
        disabled=True,
        tooltip="Enregistrer un message vocal",
    )
    message_field = ft.TextField(
        hint_text="Message chiffré",
        hint_style=ft.TextStyle(color=MUTED),
        text_size=16,
        border_radius=18,
        bgcolor=CARD,
        border_color=HAIRLINE,
        focused_border_color=HAIRLINE,
        border_width=1,
        cursor_color=BLUE,
        dense=True,
        content_padding=ft.padding.symmetric(horizontal=14, vertical=9),
        expand=True,
        disabled=True,
    )
    send_button = ft.IconButton(
        icon=ft.CupertinoIcons.ARROW_UP_CIRCLE_FILL,
        icon_color=BLUE,
        icon_size=32,
        disabled=True,
        tooltip="Envoyer",
    )

    composer_bar = ft.Container(
        bgcolor=SURFACE,
        border=ft.border.only(top=ft.BorderSide(0.5, HAIRLINE)),
        padding=ft.padding.symmetric(horizontal=6, vertical=6),
        content=ft.Row(
            [image_button, mic_button, message_field, send_button],
            spacing=2,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        ),
    )

    rec_timer_text = ft.Text("Enregistrement… 0:00", size=15, weight=ft.FontWeight.W_500, color=TEXT, expand=True)
    rec_cancel_btn = ft.IconButton(
        icon=ft.CupertinoIcons.TRASH,
        icon_color=RED,
        icon_size=22,
        tooltip="Annuler l’enregistrement",
    )
    rec_send_btn = ft.IconButton(
        icon=ft.CupertinoIcons.ARROW_UP_CIRCLE_FILL,
        icon_color=BLUE,
        icon_size=32,
        tooltip="Envoyer",
    )
    recording_bar = ft.Container(
        visible=False,
        bgcolor=SURFACE,
        border=ft.border.only(top=ft.BorderSide(0.5, HAIRLINE)),
        padding=ft.padding.symmetric(horizontal=14, vertical=6),
        content=ft.Row(
            [
                ft.Icon(ft.CupertinoIcons.CIRCLE_FILL, color=RED, size=12),
                rec_timer_text,
                rec_cancel_btn,
                rec_send_btn,
            ],
            spacing=8,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        ),
    )

    chat_area = ft.Container(expand=True, bgcolor=CARD)
    chat_workspace = ft.Column(
        expand=True,
        visible=False,
        spacing=0,
        controls=[
            closed_banner,
            chat_area,
            composer_bar,
            recording_bar,
        ],
    )

    chat_tab_view = ft.Column(
        expand=True,
        spacing=0,
        controls=[setup_card, waiting_card, chat_workspace],
    )

    # ------------------------------------------------------------------ Tab 1: Security & Wire inspector
    fp_value_text = ft.Text(
        "En attente d’échange RSA…",
        font_family="monospace",
        size=14,
        weight=ft.FontWeight.W_600,
        color=TEXT,
        selectable=True,
    )
    copy_fp_btn = ft.IconButton(
        icon=ft.CupertinoIcons.DOC_ON_DOC,
        icon_color=BLUE,
        icon_size=20,
        tooltip="Copier le numéro",
        disabled=True,
    )
    level_seg = _segmented([f"AES-{v}" for v in LEVEL_VALUES], 0)
    level_control_hint = ft.Text("Connectez-vous pour changer la taille de clé AES.", size=12, color=MUTED)
    sec_timing_text = ft.Text("Temps : --", size=14, color=MUTED, expand=True)
    sec_attack_btn = ft.CupertinoButton(
        text="Simuler une attaque",
        color=ORANGE,
        alignment=ft.alignment.center_left,
        padding=ft.padding.symmetric(horizontal=16, vertical=11),
        disabled=True,
        expand=True,
    )
    sec_disconnect_btn = ft.CupertinoButton(
        text="Déconnecter",
        color=RED,
        alignment=ft.alignment.center_left,
        padding=ft.padding.symmetric(horizontal=16, vertical=11),
        disabled=True,
        expand=True,
    )
    clear_wire_btn = ft.CupertinoButton(
        text="Effacer",
        color=BLUE,
        padding=ft.padding.symmetric(horizontal=8, vertical=0),
    )

    sec_conv_text = ft.Text("Aucune conversation ouverte", size=15, weight=ft.FontWeight.W_600, color=TEXT)
    sec_fp_footer = ft.Text(
        "Identique sur les deux appareils = personne n’intercepte la conversation.", size=12, color=MUTED
    )
    security_tab_view = ft.Container(
        expand=True,
        visible=False,
        padding=ft.padding.symmetric(horizontal=16, vertical=14),
        content=ft.Column(
            expand=True,
            scroll=ft.ScrollMode.AUTO,
            spacing=20,
            controls=[
                ft.Container(content=sec_conv_text, padding=ft.padding.only(left=16, top=4)),
                _section(
                    [
                        _cell(
                            ft.Row(
                                [
                                    _icon_tile(ft.CupertinoIcons.CHECKMARK_SHIELD_FILL, ORANGE),
                                    ft.Container(content=fp_value_text, expand=True),
                                    copy_fp_btn,
                                ],
                                spacing=12,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            ),
                            6,
                        )
                    ],
                    header="Numéro de sécurité",
                    footer=sec_fp_footer,
                ),
                _section(
                    [
                        _cell(ft.Row([level_seg]), 8),
                        _cell(
                            ft.Row(
                                [_icon_tile(ft.CupertinoIcons.TIMER, BLUE), sec_timing_text],
                                spacing=12,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            ),
                            8,
                        ),
                    ],
                    header="Chiffrement de session",
                    footer=level_control_hint,
                ),
                _section([ft.Row([sec_attack_btn]), ft.Row([sec_disconnect_btn])]),
                ft.Column(
                    spacing=0,
                    controls=[
                        ft.Row(
                            [
                                ft.Container(
                                    content=ft.Text("JOURNAL RÉSEAU & PAQUETS", size=12, color=MUTED),
                                    padding=ft.padding.only(left=16),
                                    expand=True,
                                ),
                                clear_wire_btn,
                            ],
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                        # Fixed height: an expanding child is not allowed inside a scrolling
                        # column; the log keeps its own inner scroll.
                        ft.Container(
                            height=320,
                            bgcolor=CARD,
                            border_radius=10,
                            content=wire_list,
                        ),
                    ],
                ),
            ],
        ),
    )

    # ------------------------------------------------------------------ Tab 2: Benchmark
    bench_size_seg = _segmented(["256 o", "1 Ko", "4 Ko"], BENCH_VALUES.index(1024))
    include_rsa_switch = ft.CupertinoSwitch(value=False, active_track_color=GREEN)
    bench_run_btn = ft.CupertinoButton(
        color="#FFFFFF",
        disabled_bgcolor="#B4B4B9",
        text="Lancer le benchmark",
        bgcolor=BLUE,
        border_radius=12,
        padding=ft.padding.symmetric(vertical=14),
        expand=True,
    )
    bench_progress = ft.ProgressBar(visible=False, color=BLUE, bgcolor=TRACK, bar_height=4, border_radius=2)
    bench_status_text = ft.Text(
        f"Appareil : {platform.system()} {platform.machine()} • AES-CBC pur Python",
        size=13,
        color=MUTED,
    )
    bench_results_col = ft.Column(spacing=20)

    benchmark_tab_view = ft.Container(
        expand=True,
        visible=False,
        padding=ft.padding.symmetric(horizontal=16, vertical=14),
        content=ft.Column(
            scroll=ft.ScrollMode.AUTO,
            spacing=20,
            controls=[
                _section(
                    [
                        _cell(
                            ft.Row(
                                [
                                    _icon_tile(ft.CupertinoIcons.SPEEDOMETER, BLUE, 40),
                                    ft.Column(
                                        [
                                            ft.Text("Benchmark cryptographique", size=17, weight=ft.FontWeight.W_600, color=TEXT),
                                            bench_status_text,
                                        ],
                                        spacing=1,
                                        expand=True,
                                    ),
                                ],
                                spacing=12,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            ),
                            12,
                        )
                    ]
                ),
                _section([_cell(ft.Row([bench_size_seg]), 8)], header="Taille du bloc de test"),
                _section(
                    [
                        _cell(
                            ft.Row(
                                [
                                    ft.Text("Inclure RSA (génération de clé)", size=16, color=TEXT, expand=True),
                                    include_rsa_switch,
                                ],
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            ),
                            6,
                        )
                    ]
                ),
                ft.Row([bench_run_btn]),
                bench_progress,
                bench_results_col,
            ],
        ),
    )

    # ------------------------------------------------------------------ Message & wire builders
    def _now_str() -> str:
        return datetime.now().strftime("%H:%M")

    def _bubble_radius(mine: bool):
        return ft.border_radius.only(
            top_left=18,
            top_right=18,
            bottom_left=18 if mine else 5,
            bottom_right=5 if mine else 18,
        )

    def _append_bubble_row(conv: Conversation, bubble: ft.Control, meta: str, mine: bool):
        """Bubble with a small grey caption underneath, aligned to its side."""
        column = ft.Column(
            spacing=2,
            tight=True,
            horizontal_alignment=ft.CrossAxisAlignment.END if mine else ft.CrossAxisAlignment.START,
            controls=[
                bubble,
                ft.Container(
                    content=ft.Text(meta, size=10, color=MUTED),
                    padding=ft.padding.symmetric(horizontal=6),
                ),
            ],
        )
        conv.chat_list.controls.append(
            ft.Row(
                [
                    ft.Container(
                        content=column,
                        margin=ft.margin.only(left=56 if mine else 0, right=0 if mine else 56, bottom=4),
                        expand=True,
                        expand_loose=True,
                    )
                ],
                alignment=ft.MainAxisAlignment.END if mine else ft.MainAxisAlignment.START,
            )
        )

    def append_chat_bubble(conv: Conversation, text: str, mine: bool):
        bits = conv.aes_bits or 128
        meta = f"{'Moi' if mine else conv.title} · AES-{bits} · {_now_str()}"
        bubble = ft.Container(
            bgcolor=BLUE if mine else FILL,
            border_radius=_bubble_radius(mine),
            padding=ft.padding.symmetric(horizontal=13, vertical=8),
            content=ft.Text(text, size=16, color="#FFFFFF" if mine else TEXT, selectable=True),
        )
        _append_bubble_row(conv, bubble, meta, mine)

    def show_image_preview(b64: str, filename: str):
        dlg = ft.CupertinoAlertDialog(
            title=ft.Text(filename, size=15),
            content=ft.Container(
                content=ft.Image(
                    src_base64=b64,
                    fit=ft.ImageFit.CONTAIN,
                    border_radius=10,
                ),
                width=260,
                height=260,
                padding=ft.padding.only(top=10),
            ),
            actions=[
                ft.CupertinoDialogAction("Fermer", is_default_action=True, on_click=lambda _: page.close(dlg)),
            ],
        )
        page.open(dlg)

    def append_image_bubble(conv: Conversation, image_bytes: bytes, filename: str, mine: bool):
        bits = conv.aes_bits or 128
        size_kb = max(1, (len(image_bytes) + 512) // 1024)
        meta = f"{'Moi' if mine else conv.title} · {filename} ({size_kb} Ko) · AES-{bits} · {_now_str()}"
        b64 = base64.b64encode(image_bytes).decode("ascii")
        img_widget = ft.Image(
            src_base64=b64,
            width=230,
            height=200,
            fit=ft.ImageFit.CONTAIN,
            border_radius=16,
            error_content=ft.Container(
                padding=12,
                bgcolor=FILL,
                border_radius=12,
                content=ft.Text(f"Aperçu indisponible ({filename})", size=12, color=MUTED),
            ),
        )
        bubble = ft.Container(
            bgcolor=BLUE if mine else FILL,
            border_radius=_bubble_radius(mine),
            padding=ft.padding.all(3),
            on_click=lambda _, data=b64, name=filename: show_image_preview(data, name),
            content=img_widget,
        )
        _append_bubble_row(conv, bubble, meta, mine)

    def _format_duration(ms: int) -> str:
        secs = max(0, (ms + 500) // 1000)
        return f"{secs // 60}:{secs % 60:02d}"

    temp_audio_files: list[str] = []
    audio_player: Optional[fta.Audio] = None
    active_audio_btn: Optional[ft.IconButton] = None
    active_audio_path: Optional[str] = None
    audio_playing = False
    audio_paused = False

    def on_audio_state_changed(e: fta.AudioStateChangeEvent):
        nonlocal audio_playing, audio_paused
        if e.state in (fta.AudioState.COMPLETED, fta.AudioState.STOPPED):
            audio_playing = False
            audio_paused = False
            if active_audio_btn is not None:
                active_audio_btn.icon = ICON_PLAY
                page.update()
        elif e.state == fta.AudioState.PAUSED:
            audio_playing = False
            audio_paused = True
        elif e.state == fta.AudioState.PLAYING:
            audio_playing = True
            audio_paused = False

    def toggle_audio_playback(btn: ft.IconButton, path: str):
        nonlocal audio_player, active_audio_btn, active_audio_path, audio_playing, audio_paused
        if audio_player is None:
            audio_player = fta.Audio(
                src=path,
                autoplay=True,
                on_state_changed=on_audio_state_changed,
            )
            page.overlay.append(audio_player)
            active_audio_btn = btn
            active_audio_path = path
            audio_playing = True
            audio_paused = False
            btn.icon = ICON_PAUSE
            page.update()
            return

        if active_audio_path == path:
            if audio_playing:
                audio_player.pause()
                audio_playing = False
                audio_paused = True
                btn.icon = ICON_PLAY
            elif audio_paused:
                audio_player.resume()
                audio_playing = True
                audio_paused = False
                btn.icon = ICON_PAUSE
            else:
                audio_player.play()
                audio_playing = True
                audio_paused = False
                btn.icon = ICON_PAUSE
            page.update()
            return

        if active_audio_btn is not None:
            active_audio_btn.icon = ICON_PLAY
        active_audio_btn = btn
        active_audio_path = path
        audio_playing = True
        audio_paused = False
        btn.icon = ICON_PAUSE
        audio_player.src = path
        audio_player.autoplay = True
        page.update()

    def append_audio_bubble(conv: Conversation, audio_bytes: bytes, filename: str, duration_ms: int, mine: bool):
        bits = conv.aes_bits or 128
        size_kb = max(1, (len(audio_bytes) + 512) // 1024)
        ext = os.path.splitext(filename)[1] or ".m4a"
        tmp_path = os.path.join(tempfile.gettempdir(), f"aes_audio_{uuid.uuid4().hex[:10]}{ext}")
        with open(tmp_path, "wb") as fp:
            fp.write(audio_bytes)
        temp_audio_files.append(tmp_path)

        dur_label = _format_duration(duration_ms) if duration_ms > 0 else f"{size_kb} Ko"
        meta = f"{'Moi' if mine else conv.title} · {size_kb} Ko · AES-{bits} · {_now_str()}"
        fg = "#FFFFFF" if mine else TEXT
        play_btn = ft.IconButton(
            icon=ICON_PLAY,
            icon_color=fg if mine else BLUE,
            icon_size=22,
            tooltip="Lire / Pause",
        )
        play_btn.on_click = lambda _, b=play_btn, p=tmp_path: toggle_audio_playback(b, p)

        bubble = ft.Container(
            bgcolor=BLUE if mine else FILL,
            border_radius=_bubble_radius(mine),
            padding=ft.padding.only(left=4, right=14, top=4, bottom=4),
            content=ft.Row(
                [
                    play_btn,
                    ft.Icon(ft.CupertinoIcons.WAVEFORM, color=fg, size=22),
                    ft.Column(
                        [
                            ft.Text("Message vocal", size=14, weight=ft.FontWeight.W_500, color=fg),
                            ft.Text(dur_label, size=12, color="#DDEBFF" if mine else MUTED),
                        ],
                        spacing=0,
                        tight=True,
                    ),
                ],
                spacing=8,
                tight=True,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )
        _append_bubble_row(conv, bubble, meta, mine)

    def append_system_pill(conv: Conversation, text: str):
        if "Tampered" in text or "altéré" in text:
            fg, bg, icon = RED, TINT_RED, ft.CupertinoIcons.EXCLAMATIONMARK_TRIANGLE_FILL
        elif text.startswith(">>"):
            fg, bg, icon = ORANGE, None, ft.CupertinoIcons.ARROW_UP_ARROW_DOWN
        else:
            fg, bg, icon = MUTED, None, ft.CupertinoIcons.LOCK_FILL

        conv.chat_list.controls.append(
            ft.Row(
                [
                    ft.Container(
                        bgcolor=bg,
                        border_radius=12,
                        padding=ft.padding.symmetric(horizontal=10, vertical=4 if bg else 2),
                        margin=ft.margin.symmetric(horizontal=24, vertical=6),
                        expand=True,
                        expand_loose=True,
                        content=ft.Row(
                            [
                                ft.Icon(icon, size=12, color=fg),
                                ft.Text(
                                    text,
                                    size=12,
                                    color=fg,
                                    weight=ft.FontWeight.W_500,
                                    selectable=True,
                                    text_align=ft.TextAlign.CENTER,
                                    expand=True,
                                    expand_loose=True,
                                ),
                            ],
                            spacing=5,
                            tight=True,
                            alignment=ft.MainAxisAlignment.CENTER,
                        ),
                    )
                ],
                alignment=ft.MainAxisAlignment.CENTER,
            )
        )

    def append_wire_item(text: str, who: Optional[str] = None):
        color = "#3C3C43"
        if "[ATTACKER]" in text or "Tampered" in text:
            color = RED
        elif text.startswith("[RSA]") or text.startswith("[NET]"):
            color = BLUE
        elif text.startswith("[AES-"):
            color = GREEN
        elif text.startswith("[temps]"):
            color = ORANGE
        wire_list.controls.append(
            ft.Text(
                f"{_now_str()}  {f'({who}) ' if who else ''}{text}",
                font_family="monospace",
                size=11,
                color=color,
                selectable=True,
            )
        )

    # ------------------------------------------------------------------ UI state synchronization
    def live_conversations() -> list:
        return [c for c in conversations.values() if c.live and c.status != "incoming"]

    def status_line(conv: Conversation) -> str:
        if conv.trust == "changed" and conv.status in ("ready", "closed"):
            return "⚠ Clé différente · " + _status_text(conv)
        return _status_text(conv)

    def _status_text(conv: Conversation) -> str:
        if conv.status == "pending":
            return "Demande de connexion · touchez pour répondre"
        if conv.status == "requesting":
            return "Demande envoyée…"
        if conv.status == "connecting":
            return "Connexion…"
        if conv.status == "closed":
            return f"Terminée · {conv.closed_reason}" if conv.closed_reason else "Terminée"
        return conv.preview or "Conversation chiffrée"

    def refresh_header():
        conv = active
        back_btn.visible = conv is not None
        if conv is None:
            count = sum(1 for c in conversations.values() if c.status == "ready")
            status_dot.bgcolor = GREEN if count else MUTED
            status_label.value = "Messagerie chiffrée"
            epoch_label.value = (
                f"{count} conversation{'s' if count > 1 else ''} active{'s' if count > 1 else ''}"
                if count
                else "Prêt à recevoir des demandes"
            )
            aes_badge.visible = False
            header_attack_btn.visible = False
            header_disconnect_btn.visible = False
            header_fp_btn.visible = False
            avatar_initials.visible = False
            avatar_icon.visible = True
            return

        status_label.value = conv.title
        if conv.status == "ready":
            bits = conv.aes_bits or conv.node.aes_bits
            status_dot.bgcolor = GREEN
            epoch_label.value = f"{conv.node.role.upper()} · epoch {conv.node.epoch}"
            aes_badge.visible = True
            aes_badge_text.value = f"AES-{bits}"
            aes_badge_text.color = _aes_color(bits)
        elif conv.status == "closed":
            status_dot.bgcolor = MUTED
            epoch_label.value = "Terminée"
            aes_badge.visible = False
        else:
            status_dot.bgcolor = ORANGE
            epoch_label.value = status_line(conv)
            aes_badge.visible = False
        header_attack_btn.visible = conv.status == "ready"
        header_disconnect_btn.visible = conv.live
        header_fp_btn.visible = bool(conv.fingerprint)
        header_fp_btn.icon_color = BLUE
        initials = "".join(w[0] for w in conv.title.split()[:2]).upper()
        avatar_initials.value = initials
        avatar_initials.visible = bool(initials)
        avatar_icon.visible = not avatar_initials.visible

    def set_session_controls_enabled(enabled: bool):
        image_button.disabled = not enabled
        mic_button.disabled = not enabled
        message_field.disabled = not enabled
        send_button.disabled = not enabled
        sec_attack_btn.disabled = not enabled
        sec_disconnect_btn.disabled = not enabled
        level_seg.disabled = not enabled
        level_control_hint.value = (
            "Choisissez la taille de clé AES (renégociée via RSA)."
            if enabled
            else "Ouvrez une conversation active pour changer la taille de clé AES."
        )

    def refresh_security():
        conv = active
        if conv is None:
            sec_conv_text.value = "Aucune conversation ouverte"
            fp_value_text.value = "Ouvrez une conversation pour voir son empreinte."
            copy_fp_btn.disabled = True
            sec_timing_text.value = "Temps : --"
            return
        sec_conv_text.value = f"Conversation avec {conv.title}"
        fp_value_text.value = conv.fingerprint or "En attente d’échange RSA…"
        if conv.safety:
            sec_fp_footer.value = (
                f"Comparez ce numéro avec celui affiché chez {conv.title} : identique = personne n’intercepte "
                "la conversation. Il reste le même à chaque reconnexion avec cet appareil. "
                + {
                    "known": "Appareil connu : même clé d’identité qu’avant.",
                    "changed": "⚠ Clé différente de celle de l’appareil de ce nom connu auparavant.",
                }.get(conv.trust, "Nouvel appareil : vérifiez-le une fois.")
            )
            sec_fp_footer.color = RED if conv.trust == "changed" else MUTED
        else:
            sec_fp_footer.value = (
                "Empreinte de la clé RSA de cette session (l’autre appareil n’a pas de clé d’identité) : "
                "comparez-la sur les deux appareils à chaque connexion."
            )
            sec_fp_footer.color = MUTED
        copy_fp_btn.disabled = not conv.fingerprint
        sec_timing_text.value = conv.timing_text
        if conv.aes_bits in LEVEL_VALUES:
            level_seg.selected_index = LEVEL_VALUES.index(conv.aes_bits)

    def refresh_view():
        conv = active
        if conv is None:
            setup_card.visible = True
            waiting_card.visible = False
            chat_workspace.visible = False
        elif conv.status in WAITING_STATUSES:
            setup_card.visible = False
            waiting_card.visible = True
            chat_workspace.visible = False
            waiting_title.value = conv.wait_title or conv.title
            waiting_detail.value = conv.wait_detail
        else:
            setup_card.visible = False
            waiting_card.visible = False
            chat_workspace.visible = True
            chat_area.content = conv.chat_list
            closed_banner.visible = conv.status == "closed"
            closed_banner_text.value = conv.closed_reason or "Conversation terminée."
        set_session_controls_enabled(conv is not None and conv.status == "ready")
        refresh_header()
        refresh_security()

    conversation_rows: dict = {}     # conversation id -> (row, parts); reused so taps stay valid

    def _conversation_row(conv: Conversation) -> ft.Control:
        entry = conversation_rows.get(conv.id)
        if entry is None:
            parts = {
                "avatar": ft.Container(
                    width=40,
                    height=40,
                    border_radius=20,
                    alignment=ft.alignment.center,
                    content=ft.Text("", size=15, weight=ft.FontWeight.W_600, color="#FFFFFF"),
                ),
                "title": ft.Text("", size=16, color=TEXT, max_lines=1, overflow=ft.TextOverflow.ELLIPSIS),
                "status": ft.Text("", size=13, max_lines=1, overflow=ft.TextOverflow.ELLIPSIS),
                "badge_text": ft.Text("", size=12, color="#FFFFFF", weight=ft.FontWeight.W_600),
            }
            parts["badge"] = ft.Container(
                content=parts["badge_text"],
                bgcolor=BLUE,
                border_radius=10,
                padding=ft.padding.symmetric(horizontal=7, vertical=1),
            )
            row = ft.Container(
                padding=ft.padding.symmetric(horizontal=16, vertical=8),
                ink=True,
                on_click=lambda _, cid=conv.id: conversations.get(cid) and open_conversation(conversations[cid]),
                content=ft.Row(
                    [
                        parts["avatar"],
                        ft.Column([parts["title"], parts["status"]], spacing=1, expand=True),
                        parts["badge"],
                        ft.Icon(ft.CupertinoIcons.CHEVRON_RIGHT, size=16, color=HAIRLINE),
                    ],
                    spacing=12,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
            )
            entry = conversation_rows[conv.id] = (row, parts)
        row, parts = entry
        parts["avatar"].bgcolor = {"ready": BLUE, "closed": MUTED, "pending": ORANGE}.get(conv.status, INDIGO)
        parts["avatar"].content.value = "".join(w[0] for w in conv.title.split()[:2]).upper() or "?"
        parts["title"].value = conv.title
        parts["title"].weight = ft.FontWeight.W_600 if conv.unread else ft.FontWeight.NORMAL
        parts["status"].value = status_line(conv)
        parts["status"].color = ORANGE if conv.status == "pending" else MUTED
        parts["badge"].visible = conv.unread > 0
        parts["badge_text"].value = str(min(conv.unread, 99))
        return row

    def render_conversations():
        for cid in [cid for cid in conversation_rows if cid not in conversations]:
            del conversation_rows[cid]
        shown = sorted(
            (c for c in conversations.values() if c.status != "incoming"),
            # Stable order (not by last message): rows must not move under a tap.
            key=lambda c: (not c.live, -c.id),
        )
        rows: list = []
        for i, conv in enumerate(shown):
            if i:
                rows.append(_hairline(68))
            rows.append(_conversation_row(conv))
        conversations_col.controls = rows
        conversations_section.visible = bool(rows)

    def refresh_all():
        render_conversations()
        refresh_view()

    def update_service():
        """Android: the service notification summarises what the app is doing."""
        if listener is None:
            return
        ready_convs = [c for c in conversations.values() if c.status == "ready"]
        if not ready_convs:
            keep_alive(
                "AES · prêt à recevoir des demandes",
                f"Visible sous le nom « {listener.name} »"
                if listener.discoverable
                else "Invisible · joignable par adresse IP",
            )
        elif len(ready_convs) == 1:
            keep_alive(f"Connecté avec {ready_convs[0].title}", "Conversation chiffrée active · touchez pour ouvrir")
        else:
            keep_alive(
                f"{len(ready_convs)} conversations chiffrées actives",
                ", ".join(c.title for c in ready_convs),
            )

    set_session_controls_enabled(False)
    refresh_header()

    # ------------------------------------------------------------------ Navigation between conversations
    def open_conversation(conv: Conversation):
        nonlocal active
        if conv.id not in conversations:
            return
        if conv.status == "pending":          # answer the request first
            if conv in request_queue:
                request_queue.remove(conv)
            request_queue.insert(0, conv)
            close_request_dialog()
            show_next_request()
            page.update()
            return
        if active is not conv and recording_active:
            page.run_task(cancel_voice_record)
        active = conv
        conv.unread = 0
        if background is not None:
            bg_task("effacer notification", background.cancel_notification(message_notification_id(conv.id)))
        refresh_all()
        page.update()

    def go_home(_=None):
        nonlocal active
        if recording_active:
            page.run_task(cancel_voice_record)
        active = None
        setup_error_text.visible = False
        refresh_all()
        page.update()

    def remove_conversation(conv: Conversation):
        nonlocal active
        conversations.pop(conv.id, None)
        forget_request(conv)
        if active is conv:
            active = None

    def delete_active(_):
        conv = active
        if conv is None or conv.live:
            return
        remove_conversation(conv)
        go_home()

    # ------------------------------------------------------------------ Event bridge (network threads -> UI loop)
    def callbacks_for(cid: int):
        return {
            name: (lambda *args, _n=name: loop.call_soon_threadsafe(events.put_nowait, (cid, _n, args)))
            for name in SecureNode.EVENTS
        }

    def mark_incoming(conv: Conversation, preview: str):
        conv.touch(preview)
        if active is not conv or current_tab != 0 or app_in_background:
            conv.unread += 1
        notify_conversation(conv, preview)

    merged_ids: dict = {}    # id of a conversation merged away -> id of the one that took it over

    def ended_conversation_with(identity_id: str = "", name: str = "", exclude=None) -> Optional[Conversation]:
        """Most recent ended conversation with that device. With an identity id: only a
        conversation whose device PROVED that same key. Without (older apps): by name,
        and only among conversations whose device had no identity key either."""
        for conv in sorted(conversations.values(), key=lambda c: -c.id):
            if conv is exclude or conv.status != "closed":
                continue
            if identity_id and conv.identity == identity_id:
                return conv
            if not identity_id and name and not conv.identity and conv.title == name:
                return conv
        return None

    def live_conversation_with(identity_id: str, exclude=None) -> Optional[Conversation]:
        for conv in conversations.values():
            if conv is not exclude and conv.live and conv.status != "incoming" and conv.identity == identity_id:
                return conv
        return None

    def retire_node(conv: Conversation):
        """Closes a conversation's connection without reporting it (it is being replaced)."""
        node = conv.node
        if node is not None:
            for event in SecureNode.EVENTS:
                setattr(node, event, lambda *a: None)
            node.close()
        forget_request(conv)
        conv.status = "closed"

    def remember_contact(identity_id: str, name: str):
        entry = contacts.setdefault(identity_id, {})
        entry["name"], entry["seen"] = name, int(time.time())
        page.run_task(save_contacts)

    async def save_contacts():
        try:
            await page.client_storage.set_async(CONTACTS_KEY, contacts)
        except Exception as exc:
            append_wire_item(f"[ID] contacts non enregistrés ({exc})")

    def other_key_for_name(name: str, identity_id: str) -> bool:
        """A known device with this name had a DIFFERENT identity key."""
        wanted = name.casefold()
        return any(
            cid != identity_id and str(info.get("name", "")).casefold() == wanted
            for cid, info in contacts.items()
        )

    def resume_in(old: Conversation, new: Conversation):
        """The device of an ended conversation is back: carry on in the old conversation
        (same history) instead of opening a second one for it."""
        nonlocal active
        old.node, old.status, old.ip = new.node, new.status, new.ip or old.ip
        old.wait_title, old.wait_detail = new.wait_title, new.wait_detail
        old.fingerprint, old.aes_bits, old.timings = "", None, {}
        old.timing_text = "Temps : --"
        old.closed_reason, old.cancelled = "", False
        old.notified, old.request_notified = 0, False
        old.safety, old.trust = "", ""
        old.unread += new.unread
        append_system_pill(old, "Nouvelle connexion")
        old.chat_list.controls.extend(new.chat_list.controls)
        conversations.pop(new.id, None)
        merged_ids[new.id] = old.id
        for cid, target in merged_ids.items():
            if target == new.id:
                merged_ids[cid] = old.id
        if new in request_queue:
            request_queue[request_queue.index(new)] = old
        if active is new:
            active = old

    def handle_event(conv: Conversation, name: str, args: tuple):
        if name == "on_chat":
            text, mine = args
            append_chat_bubble(conv, text, mine)
            if mine:
                conv.touch(f"Vous : {text}")
            else:
                mark_incoming(conv, text)
        elif name == "on_image":
            image_bytes, filename, mine = args
            append_image_bubble(conv, image_bytes, filename, mine)
            if mine:
                conv.touch("Vous : 📷 Image")
            else:
                mark_incoming(conv, "📷 Image")
        elif name == "on_audio":
            audio_bytes, filename, duration_ms, mine = args
            append_audio_bubble(conv, audio_bytes, filename, duration_ms, mine)
            if mine:
                conv.touch("Vous : 🎤 Message vocal")
            else:
                mark_incoming(conv, "🎤 Message vocal")
        elif name == "on_wire":
            append_wire_item(args[0], conv.title)
        elif name == "on_system":
            msg = args[0]
            append_system_pill(conv, msg)
            append_wire_item(msg, conv.title)
            if conv.status in WAITING_STATUSES:
                conv.wait_detail = msg
                if conv.status == "requesting" and conv.node is not None and conv.node.accepted:
                    conv.status = "connecting"
                    conv.wait_title = f"Connexion avec {conv.title}"
            if "Tampered" in msg or "altéré" in msg:
                notify_conversation(conv, msg, alert=True)
        elif name == "on_level":
            conv.aes_bits = args[0]
        elif name == "on_timing":
            kind, bits, milliseconds, byte_count = args
            conv.timings[kind] = f"{kind} {milliseconds:.2f} ms"
            summary = "  |  ".join(conv.timings[k] for k in ("encrypt", "decrypt") if k in conv.timings)
            conv.timing_text = f"AES-{bits} ({byte_count} o) : {summary}"
            append_wire_item(f"[temps] AES-{bits} {kind} : {milliseconds:.2f} ms ({byte_count} o)", conv.title)
        elif name == "on_request":
            requester, ip = args
            conv.title, conv.ip = requester, ip
            conv.status = "pending"
            claimed = conv.node.peer_claimed_id if conv.node is not None else None
            if claimed is None:
                conv.request_note = "Ancienne version de l’app : son identité ne pourra pas être vérifiée."
            elif claimed in contacts:
                known_as = str(contacts[claimed].get("name") or "")
                conv.request_note = "Appareil déjà connu" + (
                    f" sous le nom « {known_as} »" if known_as and known_as != requester else ""
                ) + " (sa clé sera vérifiée à la connexion)."
            elif other_key_for_name(requester, claimed):
                conv.request_note = (
                    f"⚠ L’appareil « {requester} » que vous connaissez avait une autre clé : "
                    "ce n’est peut-être pas lui."
                )
            else:
                conv.request_note = "Nouvel appareil."
            conv.touch()
            append_wire_item(f"[NET] Demande de connexion de « {requester} » ({ip})")
            request_queue.append(conv)
            show_next_request()
            if app_in_background:
                notify_request(conv)
        elif name == "on_identity":
            peer_id, safety = args
            previous = ended_conversation_with(peer_id, exclude=conv)
            if previous is None:
                previous = live_conversation_with(peer_id, exclude=conv)
                if previous is not None:          # it reconnected: the new connection replaces the old one
                    retire_node(previous)
                    append_system_pill(previous, "Ancienne connexion remplacée par la nouvelle.")
            if previous is not None:              # same key (whatever its name): same conversation
                resume_in(previous, conv)
                conv = previous
            conv.identity, conv.safety = peer_id, safety or ""
            if conv.safety:
                conv.fingerprint = conv.safety
            if peer_id in contacts:
                conv.trust = "known"
                append_system_pill(conv, "✓ Même appareil que lors de vos échanges précédents (clé d’identité vérifiée).")
            else:
                conv.trust = "new"
                append_system_pill(
                    conv, "Nouvel appareil : comparez une fois le numéro de sécurité sur les deux écrans (bouclier en haut)."
                )
            remember_contact(peer_id, conv.title)
        elif name == "on_peer_name":
            peer_name = args[0]
            if conv.identity and conv.was_ready and conv.title not in (peer_name, conv.ip) and conv.trust == "known":
                append_system_pill(conv, f"« {conv.title} » s’appelle maintenant « {peer_name} ».")
            if conv.identity:
                if conv.trust != "known" and other_key_for_name(peer_name, conv.identity):
                    conv.trust = "changed"
                    warning = (
                        f"⚠ « {peer_name} » n’a pas la même clé d’identité que l’appareil de ce nom connu "
                        "auparavant : autre appareil, ou application réinstallée. Vérifiez le numéro de sécurité."
                    )
                    append_system_pill(conv, warning)
                    notify_conversation(conv, warning, alert=True)
                remember_contact(conv.identity, peer_name)
            else:
                previous = ended_conversation_with(name=peer_name, exclude=conv)
                if previous is not None:          # older app, no key: matched by name only
                    resume_in(previous, conv)
                    conv = previous
                conv.trust = "unverified"
                append_system_pill(conv, "Identité non vérifiable : l’autre appareil n’a pas de clé d’identité.")
            conv.title = peer_name
            append_system_pill(conv, f"Connecté avec {conv.title}")
            update_service()
        elif name == "on_fingerprint":
            if not conv.safety:
                conv.fingerprint = args[0]
        elif name == "on_ready":
            forget_request(conv)
            conv.status = "ready"
            conv.was_ready = True
            conv.touch("Conversation chiffrée")
            append_system_pill(conv, "Canal sécurisé prêt (RSA-OAEP + AES-CBC + HMAC).")
            update_service()
        elif name == "on_closed":
            handle_closed(conv, args[0])

    def handle_closed(conv: Conversation, raw_reason: str):
        reason = translate_reason(conv, raw_reason)
        previous = conv.status
        was_active = active is conv
        forget_request(conv)
        if was_active and recording_active:
            page.run_task(cancel_voice_record)
        if previous != "ready" and conv.was_ready:
            # A new attempt in an existing conversation failed: keep the conversation.
            conv.status = "closed"
            conv.closed_reason = reason
            conv.touch()
            append_system_pill(conv, reason)
            if previous not in ("incoming", "pending") and not conv.cancelled:
                toast(f"{conv.title} : {reason}", ORANGE)
            elif previous == "pending" and raw_reason != "Request declined":
                toast(f"{conv.title} : {reason}", ORANGE)
        elif previous == "ready":
            conv.status = "closed"
            conv.closed_reason = reason
            conv.touch()
            append_system_pill(conv, reason)
            if not conv.cancelled:
                notify_conversation(conv, f"Conversation terminée : {reason}", alert=True)
        elif previous in ("incoming", "pending"):
            remove_conversation(conv)            # request declined, expired or withdrawn
            if previous == "pending" and raw_reason != "Request declined":
                toast(f"{conv.title} : {reason}", ORANGE)
        else:                                    # my request, or the key exchange, failed
            remove_conversation(conv)
            if not conv.cancelled:
                if was_active:
                    setup_error_text.value = f"{conv.title} : {reason}"
                    setup_error_text.visible = True
                toast(f"{conv.title} : {reason}", ORANGE)
        update_service()
        show_next_request()

    async def consume_events():
        while True:
            cid, name, args = await events.get()
            conv = conversations.get(merged_ids.get(cid, cid))
            if conv is None:
                continue
            try:
                handle_event(conv, name, args)
            except Exception as exc:          # keep the event loop alive whatever happens
                append_wire_item(f"[UI] erreur pendant {name} : {exc}", conv.title)
            refresh_all()
            try:
                page.update()
            except Exception:
                pass

    asyncio.create_task(consume_events())

    # ------------------------------------------------------------------ LAN discovery
    discovered: dict[str, tuple[dict, float]] = {}   # device id -> (info, last seen)
    page_closed = False

    def _host_row(info: dict) -> ft.Control:
        return ft.Container(
            padding=ft.padding.symmetric(horizontal=16, vertical=8),
            ink=True,
            on_click=lambda _, h=info: page.run_task(connect_to_host, h["ip"], h["port"], h["name"]),
            content=ft.Row(
                [
                    _icon_tile(ft.CupertinoIcons.DESKTOPCOMPUTER, GREEN),
                    ft.Column(
                        [
                            ft.Text(info["name"], size=16, color=TEXT),
                            ft.Text(
                                " · ".join(
                                    part
                                    for part in (
                                        info.get("device"),
                                        info["ip"],
                                        f"port {info['port']}" if info["port"] != DEFAULT_PORT else "",
                                    )
                                    if part
                                ),
                                size=12,
                                color=MUTED,
                            ),
                        ],
                        spacing=0,
                        expand=True,
                    ),
                    ft.Icon(ft.CupertinoIcons.CHEVRON_RIGHT, size=16, color=HAIRLINE),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )

    def in_conversation_with(info: dict) -> bool:
        """This nearby device already has an open conversation with me."""
        key = info.get("key") or ""
        for conv in conversations.values():
            if conv.status not in ("ready", "connecting", "requesting"):
                continue
            if key and conv.identity.startswith(key):
                return True                    # same identity key (the usual case)
            if conv.status != "ready" and conv.ip == info["ip"] and conv.port == info["port"]:
                return True                    # my request to it is still in progress
            if not key and not conv.identity and conv.title == info["name"]:
                return True                    # older app without identity key: by name
        return False

    def render_hosts():
        hosts = sorted(
            (h for h, _ in discovered.values() if not in_conversation_with(h)),
            key=lambda h: (h["name"].lower(), h["ip"]),
        )
        rows: list = []
        for i, info in enumerate(hosts):
            if i:
                rows.append(_hairline(57))
            rows.append(_host_row(info))
        if not rows:
            rows.append(_cell(ft.Text("Recherche d’appareils sur le réseau…", size=15, color=MUTED)))
        hosts_col.controls = rows

    async def discovery_loop():
        while not page_closed:
            scanning = setup_card.visible and current_tab == 0 and not app_in_background
            hosts_spinner.animating = scanning
            if not scanning:
                await asyncio.sleep(0.5)
                continue
            try:
                found = await asyncio.to_thread(discover_hosts, 1.0)
            except OSError:
                found = []
            now = time.monotonic()
            own_id = listener.id if listener is not None else None
            for info in found:
                if info["id"] != own_id:                # this device answers its own query
                    discovered[info["id"]] = (info, now)
            for host_id in [k for k, (_, seen) in discovered.items() if now - seen > 6]:
                del discovered[host_id]       # device gone or no longer visible
            render_hosts()
            try:
                page.update()
            except Exception:
                break
            await asyncio.sleep(1.5)

    render_hosts()
    asyncio.create_task(discovery_loop())

    # ------------------------------------------------------------------ Starting conversations
    def new_conversation(title: str) -> Conversation:
        nonlocal next_conversation_id
        next_conversation_id += 1
        conv = Conversation(next_conversation_id, title, new_chat_list())
        conversations[conv.id] = conv
        return conv

    async def start_connection(_, target_name: Optional[str] = None):
        setup_error_text.visible = False
        try:
            port = int((port_field.value or str(DEFAULT_PORT)).strip())
            if not 1 <= port <= 65535:
                raise ValueError("Port invalide (1–65535)")
            rsa_bits = RSA_VALUES[rsa_seg.selected_index or 0]
        except ValueError:
            setup_error_text.value = "Port invalide (1 à 65535)."
            setup_error_text.visible = True
            page.update()
            return

        ip = (ip_field.value or "").strip()
        if not ip:
            setup_error_text.value = "Saisissez l’adresse IP de l’appareil."
            setup_error_text.visible = True
            page.update()
            return
        if len(live_conversations()) >= MAX_CONVERSATIONS:
            setup_error_text.value = f"Maximum {MAX_CONVERSATIONS} conversations simultanées."
            setup_error_text.visible = True
            page.update()
            return

        my_name = my_display_name()
        if name_field.value != my_name:
            name_field.value = my_name
            await save_name()
        target = target_name or ip
        for existing in conversations.values():   # already talking to it: just open that chat
            if existing.live and existing.status != "incoming" and (
                (target_name and existing.title == target_name) or (existing.ip == ip and existing.port == port)
            ):
                open_conversation(existing)
                return
        # Which device answers is only known once it proves its key: on_identity then
        # moves this connection into that device's ended conversation, if there is one.
        conv = new_conversation(target)
        conv.ip, conv.port = ip, port
        conv.status = "requesting"
        conv.wait_title = f"Demande envoyée à {target}"
        conv.wait_detail = f"En attente de sa réponse ({REQUEST_TIMEOUT} s max)…"
        conv.node = SecureNode("join", rsa_bits, name=my_name, identity=identity, **callbacks_for(conv.id))
        open_conversation(conv)
        await asyncio.sleep(0)
        try:
            conv.node.start_join(ip, port)
            append_wire_item(f"[NET] Demande de connexion vers {ip}:{port} (RSA-{rsa_bits})", target)
        except (OSError, ValueError) as exc:
            conv.node.close()
            remove_conversation(conv)
            setup_error_text.value = f"Impossible de démarrer : {exc}"
            setup_error_text.visible = True
            refresh_all()
            page.update()

    async def save_name(_=None):
        value = clean_name(name_field.value)
        if name_field.value != value:
            name_field.value = value
            page.update()
        if listener is not None:
            listener.set_name(value or this_device)
            update_service()
        if value:
            try:
                await page.client_storage.set_async(NAME_KEY, value)
            except Exception:
                pass

    name_field.on_blur = save_name
    name_field.on_submit = save_name

    def ask_name_dialog():
        field = ft.CupertinoTextField(
            placeholder_text=this_device,
            autofocus=True,
            capitalization=ft.TextCapitalization.WORDS,
            text_size=15,
            height=36,
            bgcolor=CARD,
            border_radius=8,
            padding=ft.padding.symmetric(horizontal=8, vertical=6),
        )

        async def done(_):
            name_field.value = clean_name(field.value) or this_device
            page.close(dlg)
            await save_name()
            page.update()

        field.on_submit = done
        dlg = ft.CupertinoAlertDialog(
            modal=True,
            title=ft.Text("Comment vous appelez-vous ?"),
            content=ft.Column(
                tight=True,
                spacing=10,
                controls=[
                    ft.Text("Ce nom sera visible par les autres appareils.", size=13, color=TEXT),
                    ft.Container(content=field, height=40, padding=ft.padding.only(bottom=4)),
                ],
            ),
            actions=[ft.CupertinoDialogAction("Continuer", is_default_action=True, on_click=done)],
        )
        page.open(dlg)

    async def connect_to_host(ip: str, port: int, name: Optional[str] = None):
        ip_field.value = ip
        port_field.value = str(port)
        await start_connection(None, name)

    # ------------------------------------------------------------------ Always-on listener & incoming requests
    listener: Optional[Listener] = None
    request_dialog: Optional[ft.CupertinoAlertDialog] = None
    dialog_conv: Optional[Conversation] = None

    REASONS_FR = {
        "The other device declined the connection": "L’autre appareil a refusé la connexion.",
        "The other device is busy in another conversation": "L’autre appareil a trop de conversations ouvertes.",
        "The other device did not answer in time": "L’autre appareil n’a pas répondu à temps.",
        "No answer from the other device": "L’autre appareil n’a pas répondu.",
        "Request expired": "Demande expirée sans réponse.",
        "Request declined": "Demande refusée.",
        "Disconnected": "Conversation terminée.",
    }

    def translate_reason(conv: Conversation, reason: str) -> str:
        if reason.startswith("Identity check failed"):
            return "Vérification d’identité échouée : connexion fermée (possible usurpation)."
        if conv.status == "pending" and reason.startswith("Connection closed"):
            return "L’appareil a annulé sa demande."
        if reason.startswith("Connection closed"):
            return "L’autre appareil s’est déconnecté."
        return REASONS_FR.get(reason, reason)

    def my_display_name() -> str:
        return clean_name(name_field.value) or this_device

    def reach_summary() -> str:
        if listener is None:
            return "Démarrage de l’écoute…"
        visibility = (
            "Les appareils proches vous voient dans leur liste."
            if listener.discoverable
            else "Invisible dans les listes des autres appareils."
        )
        return (
            f"{visibility} Joignable par adresse IP : {', '.join(local_ips())} · port {listener.port}. "
            "Chaque demande de connexion doit être acceptée."
        )

    def on_incoming(conn, addr):
        """Listener thread: hands the new connection to the UI loop."""
        loop.call_soon_threadsafe(handle_incoming, conn, addr)

    def handle_incoming(conn, addr):
        if page_closed or len(live_conversations()) >= MAX_CONVERSATIONS:
            # Too many conversations: answer "busy" automatically.
            busy = SecureNode("host", name=my_display_name(), on_request=lambda *_: busy.decline("busy"))
            busy.start_incoming(conn, addr)
            return
        conv = new_conversation(addr[0])          # hidden until its request arrives
        conv.ip = addr[0]
        conv.node = SecureNode("host", name=my_display_name(), identity=identity, **callbacks_for(conv.id))
        conv.node.start_incoming(conn, addr)

    def close_request_dialog(conv: Optional[Conversation] = None):
        nonlocal request_dialog, dialog_conv
        if request_dialog is not None and (conv is None or dialog_conv is conv):
            page.close(request_dialog)
            request_dialog = None
            dialog_conv = None

    def forget_request(conv: Conversation):
        if conv in request_queue:
            request_queue.remove(conv)
        close_request_dialog(conv)
        if conv.request_notified and background is not None:
            bg_task("effacer demande", background.cancel_notification(request_notification_id(conv.id)))
        conv.request_notified = False

    async def answer_request(conv: Conversation, accept: bool):
        forget_request(conv)
        if conv.status == "pending" and conv.node is not None and not conv.node.closed:
            if accept and conv.node.accept():
                conv.status = "connecting"
                conv.wait_title = f"Connexion avec {conv.title}"
                conv.wait_detail = "Échange des clés RSA…"
                open_conversation(conv)
            elif not accept:
                conv.node.decline()
        show_next_request()
        refresh_all()
        page.update()

    def show_next_request():
        nonlocal request_dialog, dialog_conv
        if request_dialog is not None:
            return
        while request_queue and request_queue[0].status != "pending":
            request_queue.pop(0)
        if not request_queue:
            return
        conv = request_queue[0]
        waiting = len(request_queue) - 1
        dialog_conv = conv
        request_dialog = ft.CupertinoAlertDialog(
            modal=True,
            title=ft.Text("Demande de connexion"),
            content=ft.Text(
                f"« {conv.title} » ({conv.ip}) souhaite démarrer une conversation chiffrée avec vous.\n"
                + (f"{conv.request_note}\n" if conv.request_note else "")
                + f"Sans réponse, la demande expire après {REQUEST_TIMEOUT} s."
                + (f"\n{waiting} autre(s) demande(s) en attente." if waiting else "")
            ),
            actions=[
                ft.CupertinoDialogAction(
                    "Refuser", is_destructive_action=True, on_click=lambda _, c=conv: page.run_task(answer_request, c, False)
                ),
                ft.CupertinoDialogAction(
                    "Accepter", is_default_action=True, on_click=lambda _, c=conv: page.run_task(answer_request, c, True)
                ),
            ],
        )
        page.open(request_dialog)

    async def on_background_action(e):
        """A button or tap on an Android notification."""
        conv = conversations.get(e.request_id)
        if conv is None:
            return
        if e.action == "open":
            open_conversation(conv)
        elif e.action in ("accept", "decline") and conv.status == "pending":
            await answer_request(conv, e.action == "accept")

    def show_chat_tab():
        nonlocal current_tab
        if current_tab == 0:
            return
        current_tab = 0
        page.navigation_bar.selected_index = 0
        chat_tab_view.visible, security_tab_view.visible, benchmark_tab_view.visible = True, False, False
        if active is not None:
            active.unread = 0
            render_conversations()

    async def on_back_key(_):
        """Android back key: Security/Benchmark tab -> Chat tab, a conversation ->
        the list, the list -> app hidden (still running, like the Home key)."""
        if current_tab != 0:
            show_chat_tab()
            page.update()
        elif active is not None:
            go_home()
        else:
            await bg_call("move_to_back", background.move_to_back())

    if background is not None:
        background.on_action = on_background_action
        background.on_back = on_back_key

    async def on_discoverable_change(e):
        enabled = bool(discoverable_switch.value)
        if listener is not None:
            if listener.set_discoverable(enabled) != enabled:
                discoverable_switch.value = listener.discoverable
                toast(f"Découverte réseau indisponible : {listener.discovery_error}", ORANGE)
            reach_text.value = reach_summary()
            update_service()
        page.update()
        try:
            await page.client_storage.set_async(DISCOVERABLE_KEY, bool(discoverable_switch.value))
        except Exception:
            pass

    async def on_mute_change(e):
        nonlocal notifications_muted
        notifications_muted = bool(mute_switch.value)
        if notifications_muted and background is not None:
            bg_task("effacer notifications", background.cancel_notifications())
        try:
            await page.client_storage.set_async(MUTED_KEY, notifications_muted)
        except Exception:
            pass

    discoverable_switch.on_change = on_discoverable_change
    mute_switch.on_change = on_mute_change

    async def start_listening():
        nonlocal listener
        try:
            listener = await asyncio.to_thread(
                Listener,
                DEFAULT_PORT,
                my_display_name(),
                on_incoming,
                bool(discoverable_switch.value),
                identity.id if identity is not None else None,
            )
        except OSError as exc:
            reach_text.value = f"Impossible d’écouter les connexions entrantes : {exc}"
            reach_text.color = RED
            page.update()
            return
        append_wire_item(f"[NET] Écoute sur le port {listener.port} ({', '.join(local_ips())})")
        if listener.discovery_error:
            append_wire_item(f"[NET] Découverte réseau indisponible ({listener.discovery_error})")
            discoverable_switch.value = False
        reach_text.value = reach_summary()
        page.update()
        update_service()

    async def disconnect(_):
        """Ends the open conversation (or cancels my pending request)."""
        conv = active
        if conv is None or conv.node is None or not conv.live:
            return
        if conv.status in WAITING_STATUSES:
            conv.cancelled = True
        conv.node.close()

    async def send_message(_=None):
        text = (message_field.value or "").strip()
        conv = active
        if not text or conv is None or conv.status != "ready":
            return
        send_button.disabled = True
        page.update()
        try:
            await asyncio.to_thread(conv.node.send_message, text)
            if active is conv:
                message_field.value = ""
        except (OSError, RuntimeError, UnicodeError) as exc:
            append_system_pill(conv, f"Envoi impossible : {exc}")
        finally:
            send_button.disabled = not usable(active)
            page.update()

    def usable(conv: Optional[Conversation]) -> bool:
        return conv is not None and conv.status == "ready" and not conv.node.closed

    def _read_file_bytes(path: str) -> bytes:
        with open(path, "rb") as fp:
            return fp.read()

    async def send_picked_image(e: ft.FilePickerResultEvent):
        nonlocal image_target
        conv, image_target = image_target, None
        if not e.files or not usable(conv):
            return
        picked = e.files[0]
        if not picked.path:
            toast("Impossible de lire le fichier sélectionné.", RED)
            return
        if picked.size and picked.size > MAX_IMAGE_BYTES:
            toast(f"Image trop lourde (max {MAX_IMAGE_BYTES // (1024 * 1024)} Mo).", RED)
            return

        image_button.disabled = True
        send_button.disabled = True
        toast(f"Chiffrement et envoi de {picked.name}…", CARD)
        page.update()
        try:
            data = await asyncio.to_thread(_read_file_bytes, picked.path)
            if len(data) > MAX_IMAGE_BYTES:
                raise ValueError(f"Image trop lourde (max {MAX_IMAGE_BYTES // (1024 * 1024)} Mo)")
            await asyncio.to_thread(conv.node.send_image, data, picked.name or "image.png")
        except (OSError, RuntimeError, ValueError) as exc:
            append_system_pill(conv, f"Envoi image impossible : {exc}")
            toast(f"Erreur image : {exc}", RED)
        finally:
            still_ok = usable(active)
            image_button.disabled = not still_ok
            mic_button.disabled = not still_ok
            send_button.disabled = not still_ok
            page.update()

    image_target: Optional[Conversation] = None   # conversation the picked image goes to
    file_picker = ft.FilePicker(on_result=send_picked_image)
    page.overlay.append(file_picker)

    def pick_image(_):
        nonlocal image_target
        if not usable(active):
            return
        image_target = active
        file_picker.pick_files(
            dialog_title="Choisir une image",
            file_type=ft.FilePickerFileType.IMAGE,
            allow_multiple=False,
        )

    audio_rec = far.AudioRecorder(
        audio_encoder=far.AudioEncoder.AACLC,
        channels_num=1,
        sample_rate=44100,
        bit_rate=64000,
    )
    page.overlay.append(audio_rec)

    recording_active = False
    recording_conv: Optional[Conversation] = None
    recording_path: Optional[str] = None
    recording_started_at = 0.0
    recording_timer_task: Optional[asyncio.Task] = None

    async def _update_rec_timer():
        try:
            while recording_active:
                elapsed_ms = int((time.monotonic() - recording_started_at) * 1000)
                rec_timer_text.value = f"Enregistrement… {_format_duration(elapsed_ms)}"
                page.update()
                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            pass

    def _cleanup_recording_ui():
        nonlocal recording_active, recording_timer_task
        recording_active = False
        if recording_timer_task is not None:
            recording_timer_task.cancel()
            recording_timer_task = None
        recording_bar.visible = False
        composer_bar.visible = True

    async def start_voice_record(_):
        nonlocal recording_active, recording_path, recording_started_at, recording_timer_task, recording_conv
        if recording_active or not usable(active):
            return
        target = active
        try:
            has_perm = await audio_rec.has_permission_async()
        except Exception as exc:
            toast(f"Micro indisponible : {exc}", RED)
            return
        if not has_perm:
            toast("Permission microphone refusée.", RED)
            return

        rec_path = os.path.join(tempfile.gettempdir(), f"aes_rec_{uuid.uuid4().hex[:10]}.m4a")
        try:
            started = await audio_rec.invoke_method_async(
                "start_recording",
                {"outputPath": rec_path},
                wait_for_result=True,
                wait_timeout=10,
            )
        except Exception as exc:
            toast(f"Impossible de démarrer l’enregistrement : {exc}", RED)
            return
        if started != "true":
            toast("Enregistrement refusé ou non démarré.", RED)
            return

        if active is not target:              # switched conversation while asking the recorder
            try:
                await audio_rec.invoke_method_async("cancel_recording", wait_for_result=True, wait_timeout=5)
            except Exception:
                pass
            return
        recording_conv = target
        recording_path = rec_path
        recording_started_at = time.monotonic()
        recording_active = True
        rec_timer_text.value = "Enregistrement… 0:00"
        composer_bar.visible = False
        recording_bar.visible = True
        recording_timer_task = asyncio.create_task(_update_rec_timer())
        page.update()

    async def cancel_voice_record(_=None):
        nonlocal recording_path
        if not recording_active:
            return
        _cleanup_recording_ui()
        page.update()
        try:
            await audio_rec.invoke_method_async("cancel_recording", wait_for_result=True, wait_timeout=5)
        except Exception:
            pass
        if recording_path and os.path.exists(recording_path):
            try:
                os.remove(recording_path)
            except OSError:
                pass
        recording_path = None

    async def finish_and_send_voice(_):
        nonlocal recording_path
        if not recording_active:
            return
        duration_ms = max(0, int((time.monotonic() - recording_started_at) * 1000))
        fallback_path = recording_path
        _cleanup_recording_ui()
        conv = recording_conv
        if not usable(conv):
            if fallback_path and os.path.exists(fallback_path):
                try:
                    os.remove(fallback_path)
                except OSError:
                    pass
            recording_path = None
            page.update()
            return

        image_button.disabled = True
        mic_button.disabled = True
        send_button.disabled = True
        page.update()
        out_path = None
        try:
            out_path = await audio_rec.stop_recording_async() or fallback_path
            if not out_path or not os.path.exists(out_path):
                raise ValueError("Fichier audio introuvable")
            data = await asyncio.to_thread(_read_file_bytes, out_path)
            if not data:
                raise ValueError("Enregistrement vide")
            if len(data) > MAX_AUDIO_BYTES:
                raise ValueError(f"Audio trop long (max {MAX_AUDIO_BYTES // (1024 * 1024)} Mo)")
            fname = os.path.basename(out_path) or "vocal.m4a"
            await asyncio.to_thread(conv.node.send_audio, data, fname, duration_ms)
        except (OSError, RuntimeError, ValueError) as exc:
            append_system_pill(conv, f"Envoi vocal impossible : {exc}")
            toast(f"Erreur audio : {exc}", RED)
        finally:
            for p in {out_path, fallback_path}:
                if p and os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
            recording_path = None
            still_ok = usable(active)
            image_button.disabled = not still_ok
            mic_button.disabled = not still_ok
            send_button.disabled = not still_ok
            page.update()

    async def change_level(e):
        conv = active
        if not usable(conv):
            return
        bits = LEVEL_VALUES[_seg_index(e)]
        try:
            await asyncio.to_thread(conv.node.choose_level, KEY_LEVELS.index(bits // 8))
        except (OSError, RuntimeError, ValueError) as exc:
            toast(f"Changement AES impossible : {exc}", RED)

    async def simulate_attack(_):
        conv = active
        if not usable(conv):
            return
        try:
            await asyncio.to_thread(conv.node.simulate_attack)
            toast("Paquet altéré envoyé (1 bit inversé)", ORANGE)
        except (OSError, RuntimeError) as exc:
            toast(f"Simulation impossible : {exc}", RED)

    def show_fingerprint_dialog(_):
        if active is None or not active.fingerprint:
            return
        fingerprint = active.fingerprint
        is_safety = bool(active.safety)
        dlg = ft.CupertinoAlertDialog(
            title=ft.Text("Numéro de sécurité" if is_safety else "Empreinte RSA de la session"),
            content=ft.Column(
                tight=True,
                spacing=8,
                controls=[
                    ft.Container(height=4),
                    ft.Text(
                        fingerprint,
                        font_family="monospace",
                        size=15,
                        weight=ft.FontWeight.W_600,
                        color=TEXT,
                        selectable=True,
                        text_align=ft.TextAlign.CENTER,
                    ),
                    ft.Text(
                        (
                            f"Vérifiez que {active.title} affiche exactement le même numéro. "
                            "Il ne change pas tant que les deux appareils gardent leur clé d’identité."
                            if is_safety
                            else f"Vérifiez que {active.title} affiche exactement la même empreinte."
                        ),
                        size=13,
                        color=TEXT,
                        text_align=ft.TextAlign.CENTER,
                    ),
                ],
            ),
            actions=[
                ft.CupertinoDialogAction(
                    "Copier",
                    on_click=lambda _: page.run_task(copy_text, fingerprint, "Empreinte copiée"),
                ),
                ft.CupertinoDialogAction("Fermer", is_default_action=True, on_click=lambda _: page.close(dlg)),
            ],
        )
        page.open(dlg)

    def _bench_bar_row(label: str, value_ms: float, ratio: float, peak_ms: float, color: str):
        frac = min(1.0, max(0.04, value_ms / peak_ms)) if peak_ms > 0 else 0.0
        return ft.Column(
            spacing=4,
            controls=[
                ft.Row(
                    [
                        ft.Text(label, size=14, color=TEXT, expand=True),
                        ft.Text(f"{value_ms:.2f} ms (x{ratio:.2f})", size=14, color=MUTED),
                    ]
                ),
                ft.ProgressBar(value=frac, color=color, bgcolor=TRACK, bar_height=6, border_radius=3),
            ],
        )

    async def run_benchmark(_):
        nonlocal benchmark_running
        if benchmark_running:
            return
        benchmark_running = True
        bench_run_btn.disabled = True
        bench_progress.visible = True
        bench_status_text.value = "Calcul en cours… (RSA peut prendre plusieurs secondes sur mobile)"
        page.update()

        try:
            payload_bytes = BENCH_VALUES[bench_size_seg.selected_index or 0]
            rsa_bits = RSA_VALUES[rsa_seg.selected_index or 0]
            aes = await asyncio.to_thread(benchmark_aes, payload_bytes)
            rsa_result = None
            if include_rsa_switch.value:
                rsa_result = await asyncio.to_thread(benchmark_rsa, rsa_bits)

            base_enc, base_dec = aes[128]
            peak_ms = max(max(pair) for pair in aes.values())

            bench_results_col.controls.clear()
            for bits, (enc_ms, dec_ms) in aes.items():
                rounds = 10 if bits == 128 else (12 if bits == 192 else 14)
                bench_results_col.controls.append(
                    _section(
                        [
                            _cell(
                                ft.Row(
                                    [
                                        _icon_tile(ft.CupertinoIcons.LOCK_FILL, _aes_color(bits)),
                                        ft.Text(f"AES-{bits}", size=16, weight=ft.FontWeight.W_600, color=TEXT, expand=True),
                                        ft.Text(f"{rounds} tours · {payload_bytes} octets", size=13, color=MUTED),
                                    ],
                                    spacing=12,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                                9,
                            ),
                            _cell(_bench_bar_row("Chiffrement", enc_ms, enc_ms / base_enc, peak_ms, BLUE), 10),
                            _cell(_bench_bar_row("Déchiffrement", dec_ms, dec_ms / base_dec, peak_ms, ORANGE), 10),
                        ]
                    )
                )

            if rsa_result is not None:
                kg_ms, enc_ms, dec_ms = rsa_result

                def _value_row(label: str, value: str) -> ft.Control:
                    return _cell(
                        ft.Row(
                            [ft.Text(label, size=16, color=TEXT, expand=True), ft.Text(value, size=16, color=MUTED)]
                        )
                    )

                bench_results_col.controls.append(
                    _section(
                        [
                            _value_row("Génération de clé", f"{kg_ms:.0f} ms"),
                            _value_row("Chiffrement", f"{enc_ms:.2f} ms"),
                            _value_row("Déchiffrement", f"{dec_ms:.2f} ms"),
                        ],
                        header=f"RSA-{rsa_bits} (OAEP)",
                    )
                )

            bench_status_text.value = f"Terminé · {platform.system()} {platform.machine()} ({payload_bytes} o)"
        except Exception as exc:
            bench_status_text.value = f"Échec : {exc}"
            toast(f"Échec du benchmark : {exc}", RED)
        finally:
            benchmark_running = False
            bench_run_btn.disabled = False
            bench_progress.visible = False
            page.update()

    def clear_wire(_):
        wire_list.controls.clear()
        page.update()

    async def close_page(_):
        nonlocal page_closed
        page_closed = True
        if recording_active:
            await cancel_voice_record()
        if audio_player is not None:
            try:
                audio_player.release()
            except Exception:
                pass
        for p in temp_audio_files:
            try:
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass
        for conv in list(conversations.values()):
            if conv.node is not None:
                conv.node.close()
        if listener is not None:
            listener.close()
        if desktop_notifier is not None:
            desktop_notifier.close()
        stop_keep_alive()

    # Bind handlers
    connect_btn.on_click = start_connection
    cancel_connect_btn.on_click = disconnect
    header_disconnect_btn.on_click = disconnect
    sec_disconnect_btn.on_click = disconnect
    new_session_btn.on_click = delete_active
    back_btn.on_click = go_home
    image_button.on_click = pick_image
    mic_button.on_click = start_voice_record
    rec_cancel_btn.on_click = cancel_voice_record
    rec_send_btn.on_click = finish_and_send_voice
    send_button.on_click = send_message
    message_field.on_submit = send_message
    level_seg.on_change = change_level
    header_attack_btn.on_click = simulate_attack
    sec_attack_btn.on_click = simulate_attack
    header_fp_btn.on_click = show_fingerprint_dialog
    copy_fp_btn.on_click = lambda _: active and active.fingerprint and page.run_task(
        copy_text, active.fingerprint, "Empreinte copiée"
    )
    bench_run_btn.on_click = run_benchmark
    clear_wire_btn.on_click = clear_wire
    # "disconnect" is temporary (a web tab reloading resumes the same session);
    # only "close" means the session is gone, so only then stop listening.
    page.on_close = close_page

    # ------------------------------------------------------------------ Top bar & bottom navigation
    avatar = ft.Container(
        width=34,
        height=34,
        border_radius=17,
        alignment=ft.alignment.center,
        gradient=ft.LinearGradient(
            begin=ft.alignment.top_center,
            end=ft.alignment.bottom_center,
            colors=["#A8ADB8", "#858A95"],
        ),
        content=ft.Stack([avatar_icon, avatar_initials], alignment=ft.alignment.center),
    )
    top_bar = ft.Container(
        bgcolor=SURFACE,
        border=ft.border.only(bottom=ft.BorderSide(0.5, HAIRLINE)),
        padding=ft.padding.symmetric(horizontal=6, vertical=6),
        content=ft.Row(
            [
                ft.Container(width=92, content=ft.Row([back_btn, header_disconnect_btn], spacing=0)),
                ft.Column(
                    [
                        avatar,
                        ft.Row(
                            [status_dot, status_label],
                            spacing=5,
                            tight=True,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                        ft.Row([aes_badge, epoch_label], spacing=6, tight=True),
                    ],
                    spacing=2,
                    tight=True,
                    expand=True,
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                ft.Container(
                    width=92,
                    content=ft.Row([header_fp_btn, header_attack_btn], spacing=0, alignment=ft.MainAxisAlignment.END),
                ),
            ],
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        ),
    )

    def on_nav_change(e):
        nonlocal current_tab
        idx = current_tab = e.control.selected_index or 0
        if idx == 0 and active is not None:
            active.unread = 0
            render_conversations()
        chat_tab_view.visible = idx == 0
        security_tab_view.visible = idx == 1
        benchmark_tab_view.visible = idx == 2
        page.update()

    page.navigation_bar = ft.CupertinoNavigationBar(
        selected_index=0,
        bgcolor=SURFACE,
        active_color=BLUE,
        inactive_color=MUTED,
        border=ft.border.only(top=ft.BorderSide(0.5, HAIRLINE)),
        on_change=on_nav_change,
        destinations=[
            ft.NavigationBarDestination(
                icon=ft.CupertinoIcons.CHAT_BUBBLE_2,
                selected_icon=ft.CupertinoIcons.CHAT_BUBBLE_2_FILL,
                label="Chat",
            ),
            ft.NavigationBarDestination(
                icon=ft.CupertinoIcons.SHIELD,
                selected_icon=ft.CupertinoIcons.SHIELD_FILL,
                label="Sécurité",
            ),
            ft.NavigationBarDestination(
                icon=ft.CupertinoIcons.SPEEDOMETER,
                selected_icon=ft.CupertinoIcons.SPEEDOMETER,
                label="Benchmark",
            ),
        ],
    )

    page.add(
        ft.SafeArea(
            expand=True,
            content=ft.Column(
                expand=True,
                spacing=0,
                controls=[
                    top_bar,
                    ft.Container(
                        expand=True,
                        content=ft.Stack(
                            expand=True,
                            controls=[
                                chat_tab_view,
                                security_tab_view,
                                benchmark_tab_view,
                            ],
                        ),
                    ),
                ],
            ),
        )
    )

    if page.platform == ft.PagePlatform.ANDROID and background is None:
        append_wire_item(f"[BG] mode arrière-plan indisponible ({BG_IMPORT_ERROR or 'extension absente'})")
        page.update()

    try:
        saved_name = await page.client_storage.get_async(NAME_KEY)
    except Exception:
        saved_name = None
    if isinstance(saved_name, str) and clean_name(saved_name):
        name_field.value = clean_name(saved_name)
        page.update()
    else:
        ask_name_dialog()

    try:
        saved_visible = await page.client_storage.get_async(DISCOVERABLE_KEY)
        saved_muted = await page.client_storage.get_async(MUTED_KEY)
    except Exception:
        saved_visible = saved_muted = None
    if isinstance(saved_visible, bool):
        discoverable_switch.value = saved_visible
    if isinstance(saved_muted, bool):
        mute_switch.value = notifications_muted = saved_muted

    try:
        saved_contacts = await page.client_storage.get_async(CONTACTS_KEY)
    except Exception:
        saved_contacts = None
    if isinstance(saved_contacts, dict):
        contacts.update({k: v for k, v in saved_contacts.items() if isinstance(v, dict)})

    reach_text.value = "Préparation de la clé d’identité de cet appareil…"
    page.update()
    try:
        identity, created = await asyncio.to_thread(Identity.load_or_create, identity_path())
        append_wire_item(
            f"[ID] Clé d’identité {'créée' if created else 'chargée'} : {identity.id[:16]}… "
            f"({len(contacts)} appareil(s) connu(s))"
        )
    except (OSError, ValueError) as exc:
        identity = None
        append_wire_item(f"[ID] Clé d’identité indisponible ({exc}) : identité non prouvée")
    await start_listening()


if __name__ == "__main__":
    ft.app(target=main)
