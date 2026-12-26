# E2E Chat

A small end to end encrypted chat with a simple window.
I made it to learn how encryption in chat apps actually works.

This is a learning project. I'm not responsible if you use it for anything serious.

## What it does

- Two people chat through a relay server.
- Messages are encrypted on the client before they leave.
- The relay just passes bytes around. It can not read the messages.
- If someone changes a message on the way, the client notices it and closes the chat.
- Every message has its own key.
- The PANIC button deletes the chat on both sides.

## How it works

```
client A  ---> relay ---> client B
```

1. Each client makes a key pair.
2. They send the public keys through the relay (first the hash, then the key).
3. Each client combines the keys and shows a 6 digit number.
4. The two people compare the number on the phone. If it is the same, they press `Same` and chat.

## What the relay sees

The relay sees the public keys and the encrypted bytes, never the messages.

## Files

- `relay.py` passes data between the two clients
- `client.py` the chat window
- `crypto.py` key exchange, encrypt, decrypt
- `prot.py` sends and receives full messages (length in front)
- `ratchet.py` makes a new key for every message (Double Ratchet)
- `handshake.py` sends the hash of the key first and the key after
- `tests.py` tries the attacks and checks that they fail
- `experiments/` small tests I did while learning

## How to run

```
pip install cryptography
```

Open 3 terminals in the project folder:

```
python relay.py
python client.py
python client.py
```

Compare the number, press `Same` in both windows and type.

## Limitations
- It is safe only if the two numbers are the same, so always compare them.
- Only 2 people and only localhost for now.
- PANIC can not delete the other side if the connection is closed.
- Tested only on Windows.
- Written by a beginner while learning.
- Not audited.

## Roadmap

- [x] Encrypted chat (X25519 + HKDF + ChaCha20-Poly1305)
- [x] Catch tampered messages
- [x] Message framing
- [x] Handle disconnects
- [x] Safety number (stop MITM)
- [x] Double Ratchet
- [x] Panic button
- [ ] Relay as a Tor onion service
- [x] GUI
