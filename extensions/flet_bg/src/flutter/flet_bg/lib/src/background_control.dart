import 'dart:convert';

import 'package:flet/flet.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

const MethodChannel _channel = MethodChannel('aes_chat/background');

/// Invisible control that forwards Python method calls to the Android plugin.
/// On platforms without the plugin every call simply returns "false".
class BackgroundControl extends StatefulWidget {
  final Control? parent;
  final Control control;
  final FletControlBackend backend;

  const BackgroundControl(
      {super.key,
      required this.parent,
      required this.control,
      required this.backend});

  @override
  State<BackgroundControl> createState() => _BackgroundControlState();
}

class _BackgroundControlState extends State<BackgroundControl> {
  @override
  void initState() {
    super.initState();
    widget.control.onRemove.clear();
    widget.control.onRemove.add(_onRemove);
    widget.backend.subscribeMethods(widget.control.id, _handle);
    _channel.setMethodCallHandler(_fromNative);
  }

  void _onRemove() {
    _channel.setMethodCallHandler(null);
    widget.backend.unsubscribeMethods(widget.control.id);
  }

  /// Notification buttons (Accepter / Refuser) -> Python "action" event.
  Future<dynamic> _fromNative(MethodCall call) async {
    if (call.method == "onAction") {
      final args = Map<String, dynamic>.from(call.arguments as Map);
      widget.backend.triggerControlEvent(
          widget.control.id, "action", jsonEncode(args));
    }
    return null;
  }

  Future<String?> _handle(String methodName, Map<String, String> args) async {
    debugPrint("flet_bg call $methodName");
    try {
      switch (methodName) {
        case "request_permission":
          final granted =
              await _channel.invokeMethod<bool>('requestNotificationPermission');
          return (granted ?? false).toString();
        case "start_keep_alive":
          final started = await _channel.invokeMethod<bool>('startKeepAlive',
              {'title': args['title'] ?? '', 'text': args['text'] ?? ''});
          return (started ?? false).toString();
        case "stop_keep_alive":
          await _channel.invokeMethod('stopKeepAlive');
          return "true";
        case "notify":
          await _channel.invokeMethod('notify', {
            'id': int.tryParse(args['id'] ?? '') ?? 1001,
            'title': args['title'] ?? '',
            'body': args['body'] ?? '',
            'conv': int.tryParse(args['conv'] ?? '') ?? -1,
          });
          return "true";
        case "notify_request":
          await _channel.invokeMethod('notifyRequest', {
            'id': int.tryParse(args['id'] ?? '') ?? 0,
            'name': args['name'] ?? '',
          });
          return "true";
        case "cancel_notification":
          await _channel.invokeMethod('cancelNotification',
              {'id': int.tryParse(args['id'] ?? '') ?? 1003});
          return "true";
        case "cancel_notifications":
          await _channel.invokeMethod('cancelNotifications');
          return "true";
        case "move_to_back":
          final moved = await _channel.invokeMethod<bool>('moveTaskToBack');
          return (moved ?? false).toString();
      }
    } on MissingPluginException {
      debugPrint("flet_bg: no Android plugin for $methodName");
      return "false";
    } on PlatformException catch (e) {
      debugPrint("flet_bg $methodName failed: ${e.message}");
      return "false";
    }
    return null;
  }

  /// The Android back key would otherwise pop Flet's only route and finish the
  /// activity while Python keeps running in the foreground service; reopening
  /// then shows a blank page. The key is handed to Python ("back" event) instead.
  @override
  Widget build(BuildContext context) => PopScope(
        canPop: false,
        onPopInvokedWithResult: (didPop, result) {
          if (!didPop) {
            widget.backend.triggerControlEvent(widget.control.id, "back", "");
          }
        },
        child: const SizedBox.shrink(),
      );
}
