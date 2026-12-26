import socket
import threading
import prot


# TCP socket and listenner

server = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
server.bind(("127.0.0.1",5000))
server.listen()


# sends the msg and dispalay what the relay sees.
# when one client leaves it closes the other too.

def forward(from_conn,to_conn):
    while True:
        try:
            data= from_conn.recv(4096)
            if not data:
                break
            to_conn.sendall(data)
        except OSError:
            break
        print("The relay sees:", data)
    prot.close_sock(from_conn)
    prot.close_sock(to_conn)


# connects 1 and 2, and when they finish it waits for a new pair.

while True:
    print("waiting for 2 clients.")
    conn1,addr1 =server.accept()
    prot.keep_alive(conn1)
    print("connect1, ",addr1)
    conn2,addr2 =server.accept()
    prot.keep_alive(conn2)
    print("connect2 ",addr2)

    connect1= threading.Thread (target=forward,args=(conn1,conn2))
    connect2= threading.Thread (target=forward,args=(conn2,conn1))
    connect1.start()
    connect2.start()
    connect1.join()
    connect2.join()
    print("closed !")
