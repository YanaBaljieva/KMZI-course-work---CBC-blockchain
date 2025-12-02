import hashlib
import time
from typing import List, Dict
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes


BLOCK_SIZE = 16              
PBKDF2_ITERATIONS = 200_000  
DERIVED_KEY_LEN = 16         


def pad(data: bytes) -> bytes:
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len

def unpad(data: bytes) -> bytes:
    if len(data) == 0:
        raise ValueError("Empty data in unpad")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Invalid padding length")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding bytes")
    return data[:-pad_len]

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def derive_key_from_password(password: str, salt: bytes,
                             iterations: int = PBKDF2_ITERATIONS,
                             key_len: int = DERIVED_KEY_LEN) -> bytes:

    return PBKDF2(password.encode('utf-8'), salt, dkLen=key_len, count=iterations)


def aes_cbc_encrypt_bytes(plaintext_bytes: bytes, key: bytes) -> Dict[str, str]:
    iv = get_random_bytes(BLOCK_SIZE)
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    ct = cipher.encrypt(pad(plaintext_bytes))
    return {"iv": iv, "ciphertext": ct}

def aes_cbc_decrypt_bytes(package: Dict[str, str], key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv=package["iv"])
    pt_padded = cipher.decrypt(package["ciphertext"])
    return unpad(pt_padded)

class Block:
    def __init__(self,
                 index: int,
                 plaintext_payload: str,
                 key: bytes,
                 previous_hash: str = "0"*64,
                 difficulty: int = 0):
        
        self.index = index
        self.timestamp = time.time()
        self.previous_hash = previous_hash
        self.difficulty = difficulty

        enc = aes_cbc_encrypt_bytes(plaintext_payload.encode('utf-8'), key)
        self.iv = enc["iv"]               
        self.ciphertext = enc["ciphertext"]

        self.nonce = 0
        self.hash = self.mine_or_hash()

    def core_bytes(self) -> bytes:
        ts = f"{self.timestamp:.6f}"
        return (f"{self.index}|{ts}|{self.previous_hash}|{self.iv.hex()}|{self.ciphertext.hex()}|{self.nonce}").encode('utf-8')


    def calculate_hash(self) -> str:
        return sha256_hex(self.core_bytes())

    def mine_or_hash(self) -> str:
        if self.difficulty <= 0:
            return self.calculate_hash()
        prefix = "0" * self.difficulty
        while True:
            h = self.calculate_hash()
            if h.startswith(prefix):
                return h
            self.nonce += 1

    def decrypt_payload(self, key: bytes) -> str:
        return aes_cbc_decrypt_bytes({"iv": self.iv, "ciphertext": self.ciphertext}, key).decode('utf-8')


class SimpleBlockchain:
    def __init__(self, key: bytes, difficulty: int = 0):
        self.key = key
        self.difficulty = difficulty
        self.chain: List[Block] = []
        self.create_genesis()

    def create_genesis(self):
        self.chain.append(Block(0, "Genesis Block", self.key, previous_hash="0"*64, difficulty=self.difficulty))

    def add_block(self, plaintext: str):
        prev_hash = self.chain[-1].hash
        self.chain.append(Block(len(self.chain), plaintext, self.key, previous_hash=prev_hash, difficulty=self.difficulty))


    def is_valid(self) -> bool:
        for i in range(1, len(self.chain)):
            curr = self.chain[i]
            prev = self.chain[i-1]
            if curr.previous_hash != prev.hash:
                print(f"[INVALID] Link broken at index {i}: expected prev.hash {prev.hash}, got {curr.previous_hash}")
                return False
            
            recomputed = curr.calculate_hash()
            if recomputed != curr.hash:
                print(f"[INVALID] Tampering detected at index {i}: stored hash != recomputed hash")
                return False
        return True

def demo():
    print("=== CBC-Blockchain demo ===")
    password = input("Choose a password (used to derive AES key): ").strip()
    if not password:
        print("Password required. Exiting.")
        return

    salt = get_random_bytes(16)
    key = derive_key_from_password(password, salt)
    print(f"Derived AES key (hex): {key.hex()}\n")

    diff = input("Set difficulty (0 = no PoW; try 2..3 for demo): ").strip()
    try:
        diff_val = int(diff) if diff != "" else 0
    except ValueError:
        diff_val = 0

    bc = SimpleBlockchain(key, difficulty=diff_val)
    print(f"Created genesis block with hash: {bc.chain[0].hash}\n")

    payloads = ["Alice -> Bob : 10", "Carol -> Dave : 7", "Eric -> Frank : 2"]
    for p in payloads:
        print(f"Adding block with payload: {p}")
        bc.add_block(p)
        b = bc.chain[-1]
        print(f" Block index {b.index} mined with nonce={b.nonce}, hash={b.hash[:24]}...\n")

    print("\n--- Blockchain ---")
    for b in bc.chain:
        print("+------------------------------+")
        print(f"|Index: {b.index}")
        print(f"|Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(b.timestamp))}")
        print(f"|Previous hash (truncated): {b.previous_hash[:16]}...{b.previous_hash[-16:]}")
        print(f"|Hash (truncated): {b.hash[:16]}...{b.hash[-16:]}")
        print(f"|Nonce: {b.nonce}")
        print(f"|IV (hex head): {b.iv.hex()[:16]}...")
        print(f"|Ciphertext (hex head): {b.ciphertext.hex()[:32]}...")
        try:
            dec = b.decrypt_payload(key)
        except Exception as e:
            dec = f"<decrypt error: {e}>" 
        print(f"|Decrypted payload: {dec}")
        print("+------------------------------+\n")

    print("Chain valid?", bc.is_valid())

    if len(bc.chain) > 1:
        print("\n--- Demo: tampering block 1 ciphertext ---")
        old_ct = bc.chain[1].ciphertext
        bc.chain[1].ciphertext = b"tampered-data" + bc.chain[1].ciphertext[len(b"tampered-data"):]
        print("Modified block 1 ciphertext (hex head):", bc.chain[1].ciphertext.hex()[:32], "...")
        print("Chain valid after tamper?", bc.is_valid())

        bc.chain[1].ciphertext = old_ct
        print("Restored original ciphertext for demo")

        print("\n--- Demo: tampering previous_hash of block 1 ---")
        old_prev = bc.chain[1].previous_hash
        bc.chain[1].previous_hash = "0"*64  
        print(f"Modified block 1 previous_hash (truncated): {bc.chain[1].previous_hash[:16]}...{bc.chain[1].previous_hash[-16:]}")
        print("Chain valid after tampering previous_hash?", bc.is_valid())
        bc.chain[1].previous_hash = old_prev  
        print("Restored original previous_hash for demo")

if __name__ == "__main__":
    demo()
