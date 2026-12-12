"""Step 11: Peer-to-peer network for Second Bitcoin.

Uses only the Python standard library: socket, threading and json.
Messages are one JSON object per line.

Message types:
- {"type": "get_chain"} -> peer replies {"type": "chain", "data": {...}}
- {"type": "chain", "data": {...}} -> adopt if longer and valid
- {"type": "new_block", "data": {...}} -> validate and add, then relay
- {"type": "new_transaction", "data": {...}} -> validate and add to mempool, then relay
- {"type": "ping"} -> peer replies {"type": "pong"}
"""

import json
import socket
import threading

from blockchain import Block, Blockchain, Transaction


def parse_peer(peer):
    if isinstance(peer, tuple):
        return peer
    host, _, port = str(peer).rpartition(":")
    return host or "127.0.0.1", int(port)


class P2PNode:
    def __init__(self, blockchain, host="127.0.0.1", port=5000, peers=None):
        self.blockchain = blockchain
        self.host = host
        self.port = port
        self.peers = set()
        for peer in peers or []:
            self.peers.add(parse_peer(peer))
        self._server = None
        self._running = False

    def start(self):
        self._running = True
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen(10)
        server.settimeout(1.0)
        self._server = server
        thread = threading.Thread(target=self._serve, daemon=True)
        thread.start()
        # Sync from peers on startup.
        for host, port in list(self.peers):
            self.request_chain(host, port)
        return thread

    def stop(self):
        self._running = False
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass

    def _serve(self):
        while self._running:
            try:
                conn, _addr = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            thread = threading.Thread(
                target=self._handle_client, args=(conn,), daemon=True
            )
            thread.start()

    def _handle_client(self, conn):
        try:
            conn.settimeout(5.0)
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > 1024 * 1024:
                    break
            if not data:
                return
            try:
                message = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return
            reply = self._handle_message(message)
            if reply is not None:
                conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handle_message(self, message):
        msg_type = message.get("type")
        if msg_type == "ping":
            return {"type": "pong"}
        if msg_type == "get_chain":
            # Learn the requester's listening address so we can
            # broadcast back to them later.
            listen_host = message.get("listen_host")
            listen_port = message.get("listen_port")
            if listen_host and listen_port:
                peer = (listen_host, int(listen_port))
                if peer != (self.host, self.port):
                    self.peers.add(peer)
            return {"type": "chain", "data": self.blockchain.to_dict()}
        if msg_type == "chain":
            data = message.get("data")
            if data:
                self.blockchain.replace_chain(data)
            return None
        if msg_type == "new_block":
            data = message.get("data")
            if data:
                try:
                    block = Block.from_dict(data)
                except (KeyError, TypeError, ValueError):
                    return None
                if self.blockchain.add_received_block(block):
                    self.broadcast(
                        {"type": "new_block", "data": data},
                        skip=None,
                    )
            return None
        if msg_type == "new_transaction":
            data = message.get("data")
            if data:
                try:
                    tx = Transaction.from_dict(data)
                except (KeyError, TypeError, ValueError):
                    return None
                if self.blockchain.add_transaction(tx):
                    self.broadcast(
                        {"type": "new_transaction", "data": data},
                        skip=None,
                    )
            return None
        return None

    def send_message(self, host, port, message, expect_reply=False):
        try:
            sock = socket.create_connection((host, port), timeout=5.0)
            sock.settimeout(5.0)
            sock.sendall((json.dumps(message) + "\n").encode("utf-8"))
            reply = None
            if expect_reply:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                if data:
                    reply = json.loads(data.decode("utf-8"))
            sock.close()
            return reply
        except (OSError, ValueError):
            return None

    def request_chain(self, host, port):
        reply = self.send_message(
            host,
            port,
            {
                "type": "get_chain",
                "listen_host": self.host,
                "listen_port": self.port,
            },
            expect_reply=True,
        )
        if reply and reply.get("type") == "chain" and reply.get("data"):
            return self.blockchain.replace_chain(reply["data"])
        return False

    def broadcast(self, message, skip=None):
        for host, port in list(self.peers):
            if skip is not None and (host, port) == skip:
                continue
            self.send_message(host, port, message, expect_reply=False)

    def broadcast_new_block(self, block):
        self.broadcast({"type": "new_block", "data": block.to_dict()})

    def broadcast_new_transaction(self, transaction):
        self.broadcast(
            {"type": "new_transaction", "data": transaction.to_dict()}
        )

    def add_peer(self, peer):
        self.peers.add(parse_peer(peer))
