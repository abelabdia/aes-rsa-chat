import json
from typing import Any, Callable, Dict, Optional

from flet.core.control import Control
from flet.core.control_event import ControlEvent
from flet.core.event_handler import EventHandler
from flet.core.ref import Ref

MESSAGE_ID = 1001
ALERT_ID = 1002
REQUEST_ID = 1003


class BackgroundActionEvent(ControlEvent):
    """A request button was pressed, or a notification tapped."""

    def __init__(self, e: ControlEvent):
        super().__init__(e.target, e.name, e.data, e.control, e.page)
        try:
            info = json.loads(e.data or "{}")
        except ValueError:
            info = {}
        self.action: str = str(info.get("action", ""))        # "accept" | "decline" | "open"
        self.request_id: int = int(info.get("request", -1))


class AesBackground(Control):
    """
    Invisible control (put it in page.overlay) for Android only:

    * start_keep_alive / stop_keep_alive: a foreground service with an ongoing
      notification, so the connection survives while the app is in the background;
    * notify: a message notification (tapping it reopens the app);
    * notify_request: "<name> souhaite se connecter" with Accepter / Refuser
      buttons; a press raises on_action (BackgroundActionEvent);
    * the Android back key raises on_back instead of closing the app.

    Every call is best effort and returns False when unsupported or failing.
    """

    def __init__(
        self,
        on_action: Optional[Callable[[BackgroundActionEvent], Any]] = None,
        on_back: Optional[Callable[[ControlEvent], Any]] = None,
        ref: Optional[Ref] = None,
        data: Any = None,
    ):
        Control.__init__(self, ref=ref, data=data)
        self.__on_action = EventHandler(lambda e: BackgroundActionEvent(e))
        self._add_event_handler("action", self.__on_action.get_handler())
        self.on_action = on_action
        self.__on_back = EventHandler()
        self._add_event_handler("back", self.__on_back.get_handler())
        self.on_back = on_back
        self.last_result: str = ""  # raw result or error of the last call (diagnostics)

    def _get_control_name(self):
        return "aesbackground"

    async def _call(self, method: str, args: Optional[Dict[str, str]] = None, timeout: float = 10) -> bool:
        try:
            result = await self.invoke_method_async(
                method, args or {}, wait_for_result=True, wait_timeout=timeout
            )
        except Exception as exc:  # timeout, control not mounted, ...
            self.last_result = f"{type(exc).__name__}: {exc}"
            return False
        self.last_result = str(result)
        return result == "true"

    async def request_permission(self) -> bool:
        """Android 13+: asks for the notification permission (once)."""
        return await self._call("request_permission", timeout=120)

    async def start_keep_alive(self, title: str, text: str) -> bool:
        """Starts the service, or updates its notification if already running."""
        return await self._call("start_keep_alive", {"title": title, "text": text})

    async def stop_keep_alive(self) -> bool:
        return await self._call("stop_keep_alive")

    async def notify(
        self, title: str, body: str, notification_id: int = MESSAGE_ID, conversation_id: int = -1
    ) -> bool:
        """Tapping it raises on_action("open", conversation_id) when conversation_id >= 0."""
        return await self._call(
            "notify",
            {"title": title, "body": body, "id": str(notification_id), "conv": str(conversation_id)},
        )

    @property
    def on_action(self):
        return self.__on_action.handler

    @on_action.setter
    def on_action(self, handler):
        self.__on_action.handler = handler

    async def notify_request(self, request_id: int, name: str) -> bool:
        """Notification id is 2000 + request_id % 1000 (see Notifications.requestId)."""
        return await self._call("notify_request", {"id": str(request_id), "name": name})

    async def cancel_notification(self, notification_id: int = REQUEST_ID) -> bool:
        return await self._call("cancel_notification", {"id": str(notification_id)})

    async def cancel_notifications(self) -> bool:
        return await self._call("cancel_notifications")

    @property
    def on_back(self):
        """Android back key (the control blocks Flutter's own pop, which would
        finish the activity)."""
        return self.__on_back.handler

    @on_back.setter
    def on_back(self, handler):
        self.__on_back.handler = handler

    async def move_to_back(self) -> bool:
        """Hides the app like the Home key, keeping it running."""
        return await self._call("move_to_back")
