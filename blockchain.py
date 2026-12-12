import hashlib
import time

from ecdsa import SigningKey, VerifyingKey, SECP256k1, BadSignatureError


class Transaction:
    def __init__(self, sender, receiver, amount):
        self.sender = sender
        self.receiver = receiver
        self.amount = amount
        self.sender_public_key = None
        self.signature = None

    def get_message(self):
        return f"{self.sender}{self.receiver}{self.amount}"

    def sign(self, wallet):
        self.sender_public_key = wallet.public_key
        self.signature = wallet.sign(self.get_message())

    def verify(self):
        if not self.signature or not self.sender_public_key:
            return False
        # Sender address must match the public key that signed it
        address = hashlib.sha256(
            self.sender_public_key.encode()
        ).hexdigest()
        if address != self.sender:
            return False
        try:
            verifying_key = VerifyingKey.from_string(
                bytes.fromhex(self.sender_public_key),
                curve=SECP256k1
            )
            return verifying_key.verify(
                bytes.fromhex(self.signature),
                self.get_message().encode()
            )
        except (BadSignatureError, ValueError, TypeError):
            return False

    def __repr__(self):
        return (
            f"Transaction({self.sender}->{self.receiver}:"
            f"{self.amount}, sig={self.signature})"
        )

class Wallet:
    def __init__(self, name):
        self.name = name
        self.signing_key = SigningKey.generate(curve=SECP256k1)
        self.private_key = self.signing_key.to_string().hex()
        self.public_key = self.signing_key.get_verifying_key().to_string().hex()
        self.address = hashlib.sha256(self.public_key.encode()).hexdigest()

    def sign(self, message):
        return self.signing_key.sign(message.encode()).hex()


class Block:
    def __init__(self, index, data, previous_hash):
        self.index = index
        self.timestamp = time.time()
        self.data = data
        self.transactions = []
        self.reward = 0
        self.previous_hash = previous_hash
        self.nonce = 0
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        block_string = (
            str(self.index)
            + str(self.timestamp)
            + str(self.data)
            + str(self.transactions)
            + str(self.reward)
            + str(self.previous_hash)
            + str(self.nonce)
        )

        return hashlib.sha256(block_string.encode()).hexdigest()

    def mine_block(self, difficulty):
        while self.hash[:difficulty] != "0" * difficulty:
            self.nonce += 1
            self.hash = self.calculate_hash()


class Blockchain:
    def __init__(self):
        self.chain = [self.create_genesis_block()]
        self.difficulty = 4
        self.mining_reward = 50
        # UTXO set: key -> {"address":, "amount":}
        # key is f"{tx_id}:{counter}"
        self.utxos = {}
        self._utxo_counter = 0

    @property
    def balances(self):
        result = {}
        for utxo in self.utxos.values():
            result[utxo["address"]] = (
                result.get(utxo["address"], 0) + utxo["amount"]
            )
        return result

    def get_balance(self, address):
        return self.balances.get(address, 0)

    def get_utxos(self, address):
        return [
            (key, utxo)
            for key, utxo in self.utxos.items()
            if utxo["address"] == address
        ]

    def _create_utxo(self, address, amount, tx_id):
        key = f"{tx_id}:{self._utxo_counter}"
        self._utxo_counter += 1
        self.utxos[key] = {"address": address, "amount": amount}
        return key

    def create_genesis_block(self):
        return Block(0, "Genesis Block", "0")

    def add_block(self, data, miner_address, transactions=None):

        if transactions is None:
            transactions = []

        previous_block = self.chain[-1]

        new_block = Block(
            len(self.chain),
            data,
            previous_block.hash
        )

        new_block.transactions = transactions

        new_block.reward = self.mining_reward

        new_block.mine_block(self.difficulty)

        self.chain.append(new_block)

        # Mining reward as a UTXO (coinbase)
        self._create_utxo(
            miner_address,
            self.mining_reward,
            f"block{new_block.index}_coinbase"
        )

        # Process transactions against the UTXO set
        for tx_index, transaction in enumerate(transactions):

            if not transaction.verify():
                print("Transaction failed: invalid signature")
                continue

            sender_utxos = self.get_utxos(transaction.sender)
            total_input = sum(
                utxo["amount"] for _, utxo in sender_utxos
            )

            if total_input < transaction.amount:
                print("Transaction failed: insufficient balance")
                continue

            # Select UTXOs to spend, in order, until covered
            selected = []
            selected_total = 0
            for key, utxo in sender_utxos:
                selected.append(key)
                selected_total += utxo["amount"]
                if selected_total >= transaction.amount:
                    break

            # Spend the selected UTXOs (removes them, prevents double-spend)
            for key in selected:
                del self.utxos[key]

            tx_id = f"block{new_block.index}_tx{tx_index}"

            # Receiver gets a new UTXO
            self._create_utxo(
                transaction.receiver,
                transaction.amount,
                tx_id
            )

            # Change back to sender, if any
            change = selected_total - transaction.amount
            if change > 0:
                self._create_utxo(
                    transaction.sender,
                    change,
                    tx_id
                )

    def is_chain_valid(self):

        for i in range(1, len(self.chain)):

            current_block = self.chain[i]
            previous_block = self.chain[i - 1]

            if current_block.hash != current_block.calculate_hash():
                return False

            if current_block.previous_hash != previous_block.hash:
                return False

        return True


blockchain = Blockchain()

tayo_wallet = Wallet("Tayo")
bob_wallet = Wallet("Bob")

transaction1 = Transaction(
    tayo_wallet.address,
    bob_wallet.address,
    10
)
transaction1.sign(tayo_wallet)

blockchain.add_block(
    "Block 1",
    tayo_wallet.address,
    [transaction1]
)

blockchain.add_block(
    "Block 2",
    tayo_wallet.address
)


for block in blockchain.chain:

    print("----------")
    print("Block:", block.index)
    print("Data:", block.data)
    print("Previous Hash:", block.previous_hash)
    print("Hash:", block.hash)

    for transaction in block.transactions:
        print(
            "Transaction:",
            transaction.sender,
            "->",
            transaction.receiver,
            transaction.amount
        )


print("----------")
print("Is blockchain valid?", blockchain.is_chain_valid())
print("Tayo balance:", blockchain.balances[tayo_wallet.address])
print("Bob balance:", blockchain.balances[bob_wallet.address])
print("Tayo UTXOs:", len(blockchain.get_utxos(tayo_wallet.address)))
print("Bob UTXOs:", len(blockchain.get_utxos(bob_wallet.address)))
print("Total UTXOs:", len(blockchain.utxos))
tayo_wallet = Wallet("Tayo")
bob_wallet = Wallet("Bob")

print("Tayo public key:", tayo_wallet.public_key)
print("Bob public key:", bob_wallet.public_key)
print("Tayo address:", tayo_wallet.address)
print("Bob address:", bob_wallet.address)
