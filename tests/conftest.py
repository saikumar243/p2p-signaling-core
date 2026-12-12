import threading
import pytest
from p2pcore.server.mailbox import MailboxStore, serve


@pytest.fixture
def server():
    store = MailboxStore()
    srv, store = serve("127.0.0.1", 0, store)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", store
    srv.shutdown()


@pytest.fixture
def relay():
    from p2pcore.net.relay import UDPRelay
    r = UDPRelay(record=True).start()
    yield r
    r.stop()
