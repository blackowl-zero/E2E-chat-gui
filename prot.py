import socket

# Tcp framing this prevents the msgs to break.

def recv_exact(sock,n):
    buf=b""
    while len(buf)<n:
        chunk= sock.recv(n-len(buf))
        if not chunk:
            return None
        buf =buf +chunk
    return buf

def send_msg(sock,data):
    head=len(data).to_bytes(4,"big")
    sock.sendall(head+data)




def recv_msg(sock):
    head=recv_exact(sock,4)
    if head is None:
        return None
    lengh=int.from_bytes(head,"big")
    if lengh>65536:
        raise ValueError("msg is too big")
    return recv_exact(sock,lengh)


# finds out in about 35 seconds if the network died without telling us

def keep_alive(sock):
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_KEEPALIVE,1)
    sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_KEEPIDLE,20)
    sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_KEEPINTVL,5)
    sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_KEEPCNT,3)


# shutdown wakes up any thread that waits on this socket

def close_sock(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


# hidden characters and new lines can make a msg look like someone else wrote it

def clean_text(text):
    return "".join(c if c.isprintable() else " " for c in text)
