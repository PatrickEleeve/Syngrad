import json
import threading

from websocket import create_connection, WebSocketConnectionClosedException

from .base import TransportBase, list_remove_iter
from ..exceptions import SubstrateRequestException

MAX_RPC_MESSAGE_QUEUE = 1024
MAX_RECONNECT_ATTEMPTS = 3


class WebsocketTransport(TransportBase):
    def __init__(
        self,
        url=None,
        websocket=None,
        ws_options=None,
        auto_reconnect=True,
        debug_fn=None,
        on_connect=None,
        max_queue_size=MAX_RPC_MESSAGE_QUEUE,
        max_reconnect_attempts=MAX_RECONNECT_ATTEMPTS,
    ):
        super().__init__(debug_fn=debug_fn)
        if isinstance(max_queue_size, bool) or not isinstance(max_queue_size, int) or max_queue_size < 1:
            raise ValueError("max_queue_size must be a positive integer")
        if (
            isinstance(max_reconnect_attempts, bool)
            or not isinstance(max_reconnect_attempts, int)
            or max_reconnect_attempts < 0
        ):
            raise ValueError("max_reconnect_attempts must be a non-negative integer")
        self.url = url
        self.websocket = websocket
        self.ws_options = ws_options or {}
        self.auto_reconnect = auto_reconnect
        self.on_connect = on_connect
        self._max_queue_size = max_queue_size
        self._max_reconnect_attempts = max_reconnect_attempts
        self._lock = threading.RLock()
        self.__rpc_message_queue = []

        if self.websocket and callable(self.on_connect):
            self.on_connect(self.websocket)

        if self.url and not self.websocket:
            self.connect()

    def _close_socket_locked(self):
        if self.websocket is not None:
            old_socket = self.websocket
            self.websocket = None
            try:
                old_socket.close()
            except Exception:
                pass

    def connect(self):
        with self._lock:
            if self.url:
                self._close_socket_locked()
                self.__rpc_message_queue.clear()
                self.debug_message("Connecting to {} ...".format(self.url))
                self.websocket = create_connection(
                    self.url,
                    **self.ws_options
                )
                if callable(self.on_connect):
                    self.on_connect(self.websocket)

    def close(self):
        with self._lock:
            if self.websocket is not None:
                self.debug_message("Closing websocket connection")
                self._close_socket_locked()
            self.__rpc_message_queue.clear()

    def _enqueue_message_locked(self, message):
        while len(self.__rpc_message_queue) >= self._max_queue_size:
            self.__rpc_message_queue.pop(0)
        self.__rpc_message_queue.append(message)

    def rpc_request(self, payload, result_handler=None):
        with self._lock:
            request_id = payload['id']
            encoded_payload = json.dumps(payload)

            for attempt in range(self._max_reconnect_attempts + 1):
                if self.websocket is None:
                    if self.auto_reconnect and self.url and attempt < self._max_reconnect_attempts:
                        self.connect()
                    else:
                        raise WebSocketConnectionClosedException("Websocket connection is closed")
                try:
                    self.websocket.send(encoded_payload)
                    break
                except WebSocketConnectionClosedException:
                    self._close_socket_locked()
                    if self.auto_reconnect and self.url and attempt < self._max_reconnect_attempts:
                        self.debug_message("Connection Closed; Trying to reconnecting...")
                        self.connect()
                        continue
                    raise

            update_nr = 0
            json_body = None
            subscription_id = None

            while json_body is None:
                for message, remove_message in list_remove_iter(self.__rpc_message_queue):
                    if 'id' in message and message['id'] == request_id:
                        remove_message()

                        if 'error' in message:
                            raise SubstrateRequestException(message['error'])

                        if callable(result_handler):
                            subscription_id = message['result']
                            self.debug_message(f"Websocket subscription [{subscription_id}] created")
                        else:
                            json_body = message

                if subscription_id is not None and callable(result_handler):
                    for message, remove_message in list_remove_iter(self.__rpc_message_queue):
                        params = message.get('params')
                        if isinstance(params, dict) and params.get('subscription') == subscription_id:
                            remove_message()

                            self.debug_message(f"Websocket result [{subscription_id} #{update_nr}]: {message}")

                            callback_result = result_handler(message, update_nr, subscription_id)
                            if callback_result is not None:
                                json_body = callback_result

                            update_nr += 1

                if json_body is None:
                    raw_message = self.websocket.recv()
                    if not raw_message:
                        self._close_socket_locked()
                        raise WebSocketConnectionClosedException(
                            "Websocket connection closed (EOF)"
                        )
                    try:
                        parsed = json.loads(raw_message)
                    except (TypeError, json.JSONDecodeError) as exc:
                        raise SubstrateRequestException(
                            f"Invalid JSON-RPC response from websocket: {exc}"
                        ) from exc
                    if not isinstance(parsed, dict):
                        raise SubstrateRequestException(
                            "Invalid JSON-RPC response from websocket: expected JSON object"
                        )
                    self._enqueue_message_locked(parsed)

            return json_body
