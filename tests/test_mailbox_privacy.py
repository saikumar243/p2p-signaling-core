import os
from p2pcore.server.mailbox import MailboxStore, BLOB_SIZE

ID = "a" * 64


def test_rejects_wrong_size():
    s = MailboxStore()
    assert s.put(ID, b"x" * 10) == 400


def test_delete_on_read():
    s = MailboxStore()
    s.put(ID, os.urandom(BLOB_SIZE))
    assert s.get(ID) is not None
    assert s.get(ID) is None


def test_ttl_expiry():
    t = [0.0]
    s = MailboxStore(ttl=10, clock=lambda: t[0])
    s.put(ID, os.urandom(BLOB_SIZE))
    t[0] = 11
    assert s.get(ID) is None


def test_mailbox_cap():
    s = MailboxStore(max_per_mailbox=2)
    assert [s.put(ID, os.urandom(BLOB_SIZE)) for _ in range(3)] == [204, 204, 429]


def test_rate_limit():
    s = MailboxStore(rate_limit=3)
    assert [s.allow("1.2.3.4") for _ in range(4)] == [True, True, True, False]


def test_server_sees_only_uniform_blobs(server):
    """Everything the server stores is exactly BLOB_SIZE and looks random."""
    from p2pcore.client.session import Peer
    import threading
    url, store = server
    S = os.urandom(32)
    a, b = Peer(url, S, 1, True), Peer(url, S, 1, False)
    t = threading.Thread(target=b.handshake); t.start(); a.handshake(); t.join()
    a.send(b"hello")
    blobs = [x for q in store._boxes.values() for _, x in q]
    assert blobs and all(len(x) == BLOB_SIZE for x in blobs)
    assert not any(b"hello" in x for x in blobs)
