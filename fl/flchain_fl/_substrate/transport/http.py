import json

import requests

from .base import TransportBase
from ..exceptions import SubstrateRequestException, ConfigurationError

DEFAULT_HTTP_TIMEOUT = 30


class HttpTransport(TransportBase):
    def __init__(self, url, headers=None, debug_fn=None, timeout=DEFAULT_HTTP_TIMEOUT):
        super().__init__(debug_fn=debug_fn)
        self.url = url
        self.headers = headers or {
            'content-type': "application/json",
            'cache-control': "no-cache"
        }
        self.timeout = timeout
        self.session = requests.Session()

    def close(self):
        if self.session is not None:
            self.session.close()
            self.session = None

    def rpc_request(self, payload, result_handler=None):
        if result_handler:
            raise ConfigurationError("Result handlers only available for websockets (ws://) connections")

        if self.session is None:
            raise SubstrateRequestException("HTTP transport session is closed")

        response = self.session.request(
            "POST",
            self.url,
            data=json.dumps(payload),
            headers=self.headers,
            timeout=self.timeout,
        )

        if response.status_code != 200:
            raise SubstrateRequestException(
                "RPC request failed with HTTP status code {}".format(response.status_code))

        try:
            json_body = response.json()
        except ValueError as exc:
            raise SubstrateRequestException(
                f"RPC request returned invalid JSON: {exc}"
            ) from exc

        if not isinstance(json_body, dict):
            raise SubstrateRequestException("RPC request returned non-object JSON payload")

        if 'error' in json_body:
            raise SubstrateRequestException(json_body['error'])

        return json_body
