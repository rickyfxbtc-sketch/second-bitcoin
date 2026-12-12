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

    def is_well_formed(self):
        # Block/transaction rules: amount must be a positive integer,
        # sender and receiver must be set, and no self-transfer.
        if type(self.amount) is not int:
            return False
        if self.amount <= 0:
            return False
        if not self.sender or not self.receiver:
            return False
        if self.sender == self.receiver:
            return False
        return True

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
    # Step 10 monetary policy.
    # HALVING_INTERVAL is 10 for the prototype so halving can be
    # tested quickly. Change it for mainnet before launch.
    INITIAL_REWARD = 50
    HALVING_INTERVAL = 10
    MAX_SUPPLY = 21000000
    MAX_TRANSACTIONS_PER_BLOCK = 10

    def __init__(self):
        self.chain = [self.create_genesis_block()]
        self.difficulty = 4
        self.mining_reward = self.INITIAL_REWARD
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

    @property
    def total_minted(self):
        return sum(block.reward for block in self.chain)

    def get_block_reward(self, height):
        halvings = height // self.HALVING_INTERVAL
        reward = self.INITIAL_REWARD // (2 ** halvings)
        if reward <= 0:
            return 0
        remaining = self.MAX_SUPPLY - self.total_minted
        if remaining <= 0:
            return 0
        if reward > remaining:
            return remaining
        return reward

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

        # Block rule: too many transactions in one block is rejected.
        if len(transactions) > self.MAX_TRANSACTIONS_PER_BLOCK:
            print("Block rejected: too many transactions")
            return None

        previous_block = self.chain[-1]

        new_block = Block(
            len(self.chain),
            data,
            previous_block.hash
        )

        new_block.transactions = transactions

        # Halving: reward depends on block height.
        new_block.reward = self.get_block_reward(new_block.index)

        new_block.mine_block(self.difficulty)

        # Block rules: index, link, timestamp and PoW must check out
        # before the block is accepted.
        if new_block.index != previous_block.index + 1:
            print("Block rejected: bad index")
            return None
        if new_block.previous_hash != previous_block.hash:
            print("Block rejected: bad previous hash")
            return None
        if new_block.timestamp <= previous_block.timestamp:
            print("Block rejected: bad timestamp")
            return None
        if new_block.timestamp > time.time() + 7200:
            print("Block rejected: timestamp too far in future")
            return None
        if new_block.hash[:self.difficulty] != "0" * self.difficulty:
            print("Block rejected: hash does not meet difficulty")
            return None

        self.chain.append(new_block)

        # Mining reward as a UTXO (coinbase), only if reward > 0.
        if new_block.reward > 0:
            self._create_utxo(
                miner_address,
                new_block.reward,
                f"block{new_block.index}_coinbase"
            )

        # Process transactions against the UTXO set
        for tx_index, transaction in enumerate(transactions):

            if not transaction.is_well_formed():
                print("Transaction failed: bad transaction rules")
                continue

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

        return new_block

    def is_chain_valid(self):

        for i in range(1, len(self.chain)):

            current_block = self.chain[i]
            previous_block = self.chain[i - 1]

            if current_block.hash != current_block.calculate_hash():
                return False

            if current_block.previous_hash != previous_block.hash:
                return False

            if current_block.index != previous_block.index + 1:
                return False

            if current_block.timestamp <= previous_block.timestamp:
                return False

            if current_block.timestamp > time.time() + 7200:
                return False

            if current_block.hash[:self.difficulty] != "0" * self.difficulty:
                return False

            # Reward must match the halving schedule for this height.
            expected_reward = (
                self.INITIAL_REWARD
                // (2 ** (current_block.index // self.HALVING_INTERVAL))
            )
            if current_block.reward != expected_reward:
                return False

            if len(current_block.transactions) > self.MAX_TRANSACTIONS_PER_BLOCK:
                return False

            seen_signatures = set()
            for transaction in current_block.transactions:
                if not transaction.is_well_formed():
                    return False
                if not transaction.verify():
                    return False
                if transaction.signature in seen_signatures:
                    return False
                seen_signatures.add(transaction.signature)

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
print("Total minted:", blockchain.total_minted)
print("Max supply:", blockchain.MAX_SUPPLY)
print("Next block reward:", blockchain.get_block_reward(len(blockchain.chain)))
tayo_wallet = Wallet("Tayo")
bob_wallet = Wallet("Bob")

print("Tayo public key:", tayo_wallet.public_key)
print("Bob public key:", bob_wallet.public_key)
print("Tayo address:", tayo_wallet.address)
print("Bob address:", bob_wallet.address)
