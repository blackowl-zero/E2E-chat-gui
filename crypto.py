import os
import hmac
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


# adds zeros so the relay can not see the real size of the msg

def add_padding(data):
    full=len(data).to_bytes(4,"big")+data
    return full+bytes(-len(full)%256)

def remove_padding(full):
    size=int.from_bytes(full[:4],"big")
    return full[4:4+size]


# encrypts the text, ad is not secret but nobody can change it

def encrypt(key,text,ad):
    nonce = os.urandom(12)
    key_make = ChaCha20Poly1305(key)
    data = key_make.encrypt(nonce,add_padding(text.encode()),ad)
    return nonce+data

# decrypt the text and returns the clear text to the receiver

def decrypt(key,data,ad):
    key_make = ChaCha20Poly1305(key)
    nonce=data[:12]
    full=key_make.decrypt(nonce,data[12:],ad)
    return remove_padding(full).decode()


# makes the shared secret from my private and their public

def make_secret(my_private,their_public):
    return my_private.exchange(X25519PublicKey.from_public_bytes(their_public))

# makes size bytes of new keys from a secret

def make_keys(secret,salt,info,size):
    options=HKDF(algorithm=hashes.SHA256(),length=size,salt=salt,info=info)
    return options.derive(secret)

# makes the first keys of the chat

def derive_keys(my_private,their_public):
    my_public=my_private.public_key().public_bytes_raw()
    first,second=sorted([my_public,their_public])
    secret=make_secret(my_private,their_public)
    keys=make_keys(secret,None,b"e2echat start"+first+second,96)
    return keys[:32],keys[32:64],keys[64:]

# mixes a new secret in the root and returns new root and new chain

def mix_root(root,secret):
    keys=make_keys(secret,root,b"e2echat ratchet",64)
    return keys[:32],keys[32:]

# makes the key for one msg and the next chain

def next_key(chain):
    key=hmac.digest(chain,b"\x01","sha256")
    next_chain=hmac.digest(chain,b"\x02","sha256")
    return key,next_chain


# the hash that we send before the public key

def make_commit(public):
    return hashlib.sha256(b"e2echat commit"+public).digest()

# the 6 digits that the two people compare

def sefty_numb(my_public_bytes,their_public_bytes):
    first,second=sorted([my_public_bytes,their_public_bytes])
    digest=hashlib.sha256(b"e2echat code"+first+second).digest()
    numb=int.from_bytes(digest,"big")%1000000
    return str(numb).zfill(6)
