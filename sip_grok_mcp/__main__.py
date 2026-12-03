import logging

import uvicorn

from .config import get_settings
from .server import create_app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    s = get_settings()
    s.validate()
    if not s.token_hashes:
        logging.warning("GROK_MCP_TOKEN_SHA256 is empty: every request will be rejected (401)")
    # Loopback only; nginx terminates TLS on 443. No proxy headers trusted by uvicorn itself.
    uvicorn.run(create_app(), host=s.host, port=s.port, server_header=False, proxy_headers=False,
                log_level="info", access_log=False)


if __name__ == "__main__":
    main()
