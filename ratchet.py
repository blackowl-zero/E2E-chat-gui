import crypto

# Double Ratchet: every msg has its own key and the old keys are thrown away.
# state is a dict with all the keys of one chat.


# makes a new key pair and a new chain for the msgs that i send

def turn_send(state):
    state["my_private"]=crypto.X25519PrivateKey.generate()
    secret=crypto.make_secret(state["my_private"],state["their_public"])
    state["root"],state["send_chain"]=crypto.mix_root(state["root"],secret)
    state["old_send_n"]=state["send_n"]
    state["send_n"]=0


# makes a new chain for the msgs that i receive

def turn_recv(state,new_public):
    secret=crypto.make_secret(state["my_private"],new_public)
    state["root"],state["recv_chain"]=crypto.mix_root(state["root"],secret)
    state["their_public"]=new_public
    state["recv_n"]=0


# the side with the smaller public key is the first and makes the first turn

def start_ratchet(my_private,their_public):
    root,chain,session_id=crypto.derive_keys(my_private,their_public)
    state={"root":root,"session_id":session_id}
    state["my_private"]=my_private
    state["their_public"]=their_public
    state["send_n"]=0
    state["recv_n"]=0
    state["old_send_n"]=0
    if my_private.public_key().public_bytes_raw()<their_public:
        state["recv_chain"]=chain
        turn_send(state)
    else:
        state["send_chain"]=chain
        state["recv_chain"]=None
    return state


# header: my public key, how many msgs the old chain had, number of this msg

def ratchet_encrypt(state,text):
    key,state["send_chain"]=crypto.next_key(state["send_chain"])
    my_public=state["my_private"].public_key().public_bytes_raw()
    header=my_public+state["old_send_n"].to_bytes(4,"big")+state["send_n"].to_bytes(4,"big")
    state["send_n"]+=1
    return header+crypto.encrypt(key,text,state["session_id"]+header)


# tcp keeps the order, so a wrong number means that someone touched the msgs.
# after any error the state is not safe to use and the chat must close.

def ratchet_decrypt(state,packet):
    header=packet[:40]
    new_public=header[:32]
    old_n=int.from_bytes(header[32:36],"big")
    n=int.from_bytes(header[36:40],"big")

    if new_public!=state["their_public"]:
        if old_n!=state["recv_n"]:
            raise ValueError("msgs are missing")
        turn_recv(state,new_public)
        turn_send(state)

    if state["recv_chain"] is None or n!=state["recv_n"]:
        raise ValueError("wrong msg number")

    key,state["recv_chain"]=crypto.next_key(state["recv_chain"])
    state["recv_n"]+=1
    return crypto.decrypt(key,packet[40:],state["session_id"]+header)
