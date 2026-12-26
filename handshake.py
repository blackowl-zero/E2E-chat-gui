import crypto
import prot


# sends the hash of my key and waits for the hash of the other

def swap_commits(sock,my_public):
    prot.send_msg(sock,crypto.make_commit(my_public))
    their_commit=prot.recv_msg(sock)
    if their_commit is None:
        raise ConnectionError("closed")
    return their_commit


# sends my key and checks that the other did not change theirs after the hash

def swap_publics(sock,my_public,their_commit):
    sock.settimeout(30)
    prot.send_msg(sock,my_public)
    their_public=prot.recv_msg(sock)
    sock.settimeout(None)
    if their_public is None:
        raise ConnectionError("closed")
    if len(their_public)!=32 or their_public==my_public:
        raise ValueError("bad key")
    if crypto.make_commit(their_public)!=their_commit:
        raise ValueError("the key does not match the hash")
    return their_public
