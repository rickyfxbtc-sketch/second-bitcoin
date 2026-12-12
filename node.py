"""Run a Second Bitcoin node.

Usage:
  python node.py --port 5001
  python node.py --port 5002 --peer 127.0.0.1:5001

The first node mines the demo blocks. A second node syncs the chain
from its peer on startup, then keeps listening for new blocks and
transactions. Step 12: nodes run consensus every 30 seconds,
adopting the longest fully valid chain among their peers.
"""

import argparse
import time

from blockchain import Blockchain, Transaction, Wallet
from p2p import P2PNode


def main():
    parser = argparse.ArgumentParser(description="Second Bitcoin node")
    parser.add_argument("--port", type=int, default=5001)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--peer", action="append", default=[])
    args = parser.parse_args()

    blockchain = Blockchain()
    wallet = Wallet("Node")
    node = P2PNode(blockchain, host=args.host, port=args.port, peers=args.peer)
    node.start()
    print(f"Node listening on {args.host}:{args.port}")
    print(f"Peers: {sorted(node.peers) if node.peers else 'none'}")
    print(f"Chain length: {len(blockchain.chain)}")

    # If we synced a chain from a peer, use it. Otherwise mine demo blocks.
    if len(blockchain.chain) <= 1:
        print("No chain from peers, mining demo blocks...")
        tayo_wallet = Wallet("Tayo")
        bob_wallet = Wallet("Bob")
        tx = Transaction(tayo_wallet.address, bob_wallet.address, 10)
        tx.sign(tayo_wallet)
        blockchain.add_transaction(tx)
        block = blockchain.mine_pending_transactions(
            tayo_wallet.address, "Block 1"
        )
        if block is not None:
            node.broadcast_new_block(block)
        block = blockchain.add_block("Block 2", tayo_wallet.address)
        if block is not None:
            node.broadcast_new_block(block)
        print(f"Chain length: {len(blockchain.chain)}")
        print(f"Is blockchain valid? {blockchain.is_chain_valid()}")
        print(f"Tayo balance: {blockchain.get_balance(tayo_wallet.address)}")
        print(f"Bob balance: {blockchain.get_balance(bob_wallet.address)}")
    else:
        print("Synced chain from peer.")
        print(f"Is blockchain valid? {blockchain.is_chain_valid()}")

    print("Node running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(10)
            before = len(blockchain.chain)
            changed = node.resolve_conflicts()
            if changed:
                print(
                    f"Consensus: adopted longer chain "
                    f"{before} -> {len(blockchain.chain)} blocks"
                )
            print(
                f"Chain: {len(blockchain.chain)} blocks, "
                f"valid: {blockchain.is_chain_valid()}, "
                f"mempool: {len(blockchain.mempool)} txs, "
                f"peers: {len(node.peers)}"
            )
    except KeyboardInterrupt:
        print("Stopping node...")
        node.stop()


if __name__ == "__main__":
    main()
