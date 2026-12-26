import os
import socket
import subprocess
import sys
import threading
import time
import crypto
import handshake
import prot
import ratchet
from cryptography.exceptions import InvalidTag


# makes two sides that have already swapped keys

def make_pair():
    private1=crypto.X25519PrivateKey.generate()
    private2=crypto.X25519PrivateKey.generate()
    public1=private1.public_key().public_bytes_raw()
    public2=private2.public_key().public_bytes_raw()
    if public1>public2:
        private1,public1,private2,public2=private2,public2,private1,public1
    return ratchet.start_ratchet(private1,public2),ratchet.start_ratchet(private2,public1)


# checks that a function refuses the bad input

def must_fail(func,*args):
    try:
        func(*args)
    except (ValueError,InvalidTag):
        return
    raise AssertionError("the attack was accepted !")


def send(from_side,to_side,text):
    packet=ratchet.ratchet_encrypt(from_side,text)
    assert ratchet.ratchet_decrypt(to_side,packet)==text


def test_talk():
    first,second=make_pair()
    send(first,second,"café 😀")
    send(second,first,"hello")
    first,second=make_pair()
    send(second,first,"the second can start too")
    send(second,first,"again")
    for i in range(50):
        send(first,second,str(i))
        send(second,first,str(i))
        send(second,first,"")


def test_crossed():
    first,second=make_pair()
    for i in range(5):
        packets1=[ratchet.ratchet_encrypt(first,"a"+str(n)) for n in range(3)]
        packets2=[ratchet.ratchet_encrypt(second,"b"+str(n)) for n in range(3)]
        assert [ratchet.ratchet_decrypt(second,p) for p in packets1]==["a0","a1","a2"]
        assert [ratchet.ratchet_decrypt(first,p) for p in packets2]==["b0","b1","b2"]


# every msg must have its own key

def test_new_keys():
    keys=[]
    real_encrypt=crypto.encrypt
    def spy(key,text,ad):
        keys.append(key)
        return real_encrypt(key,text,ad)
    crypto.encrypt=spy
    first,second=make_pair()
    for i in range(20):
        send(first,second,"a")
        send(first,second,"a")
        send(second,first,"a")
    crypto.encrypt=real_encrypt
    assert len(keys)==60
    assert len(set(keys))==60


# the dh step gives new public keys when the two sides answer each other

def test_dh_step():
    first,second=make_pair()
    publics=set()
    for i in range(10):
        packet=ratchet.ratchet_encrypt(first,"a")
        publics.add(packet[:32])
        ratchet.ratchet_decrypt(second,packet)
        send(second,first,"b")
    assert len(publics)==10


def test_replay():
    first,second=make_pair()
    packet=ratchet.ratchet_encrypt(first,"pay 10")
    ratchet.ratchet_decrypt(second,packet)
    must_fail(ratchet.ratchet_decrypt,second,packet)


def test_reflection():
    first,second=make_pair()
    must_fail(ratchet.ratchet_decrypt,first,ratchet.ratchet_encrypt(first,"a"))
    first,second=make_pair()
    must_fail(ratchet.ratchet_decrypt,second,ratchet.ratchet_encrypt(second,"a"))


def test_missing_and_reordered():
    first,second=make_pair()
    ratchet.ratchet_encrypt(first,"lost")
    must_fail(ratchet.ratchet_decrypt,second,ratchet.ratchet_encrypt(first,"next"))

    # the last msg of the old chain is lost

    first,second=make_pair()
    send(second,first,"a")
    ratchet.ratchet_encrypt(second,"lost")
    send(first,second,"b")
    must_fail(ratchet.ratchet_decrypt,first,ratchet.ratchet_encrypt(second,"c"))


def test_changed_packet():
    size=len(ratchet.ratchet_encrypt(make_pair()[0],"hello"))
    for i in range(size):
        first,second=make_pair()
        packet=bytearray(ratchet.ratchet_encrypt(first,"hello"))
        packet[i]^=1
        must_fail(ratchet.ratchet_decrypt,second,bytes(packet))
    for size in [0,1,31,32,39,40,45,52,60]:
        first,second=make_pair()
        packet=ratchet.ratchet_encrypt(first,"hello")
        must_fail(ratchet.ratchet_decrypt,second,packet[:size])


def test_other_session():
    first1,second1=make_pair()
    first2,second2=make_pair()
    must_fail(ratchet.ratchet_decrypt,second2,ratchet.ratchet_encrypt(first1,"old"))


def test_padding():
    first,second=make_pair()
    size1=len(ratchet.ratchet_encrypt(first,"yes"))
    size2=len(ratchet.ratchet_encrypt(first,"not now, maybe later"))
    assert size1==size2


def test_number():
    for i in range(200):
        a,b=os.urandom(32),os.urandom(32)
        numb=crypto.sefty_numb(a,b)
        assert numb==crypto.sefty_numb(b,a)
        assert len(numb)==6 and numb.isdigit()


def test_clean_text():
    assert prot.clean_text("hello\nme: ok")=="hello me: ok"
    assert "\u202e" not in prot.clean_text("a\u202eb")
    assert prot.clean_text("café 😀")=="café 😀"


def test_prot():
    sock1,sock2=socket.socketpair()
    prot.send_msg(sock1,b"hello")
    assert prot.recv_msg(sock2)==b"hello"
    sock1.sendall((4000000000).to_bytes(4,"big"))
    must_fail(prot.recv_msg,sock2)
    sock1.close()
    sock2.close()


# plays the relay and sends the given commit and public to the client

def attack_handshake(make_commit_and_public):
    sock1,sock2=socket.socketpair()
    my_private=crypto.X25519PrivateKey.generate()
    my_public=my_private.public_key().public_bytes_raw()
    commit,public=make_commit_and_public(my_public)
    prot.send_msg(sock2,commit)
    prot.send_msg(sock2,public)
    their_commit=handshake.swap_commits(sock1,my_public)
    try:
        their_public=handshake.swap_publics(sock1,my_public,their_commit)
        ratchet.start_ratchet(my_private,their_public)
    finally:
        sock1.close()
        sock2.close()


def test_handshake_attacks():
    key=os.urandom(32)
    attack_handshake(lambda mine:(crypto.make_commit(key),key))
    must_fail(attack_handshake,lambda mine:(crypto.make_commit(key),os.urandom(32)))
    must_fail(attack_handshake,lambda mine:(crypto.make_commit(mine),mine))
    must_fail(attack_handshake,lambda mine:(crypto.make_commit(bytes(32)),bytes(32)))
    must_fail(attack_handshake,lambda mine:(crypto.make_commit(b"small"),b"small"))


# the public key must not leave before the other commit is here

def test_commit_first():
    sock1,sock2=socket.socketpair()
    my_public=os.urandom(32)
    threading.Thread(target=handshake.swap_commits,args=(sock1,my_public)).start()
    assert prot.recv_msg(sock2)==crypto.make_commit(my_public)
    sock2.settimeout(0.3)
    try:
        sock2.recv(1)
        raise AssertionError("the key was sent too early !")
    except TimeoutError:
        pass
    sock2.settimeout(None)
    prot.send_msg(sock2,os.urandom(32))
    sock2.close()


def join_relay(results):
    sock = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(("127.0.0.1",5000))
    my_private=crypto.X25519PrivateKey.generate()
    my_public=my_private.public_key().public_bytes_raw()
    their_commit=handshake.swap_commits(sock,my_public)
    their_public=handshake.swap_publics(sock,my_public,their_commit)
    sock.settimeout(10)
    results.append((sock,ratchet.start_ratchet(my_private,their_public),crypto.sefty_numb(my_public,their_public)))


def join_two():
    results=[]
    threads=[threading.Thread(target=join_relay,args=(results,)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results)==2
    return results


# the real relay with two clients, then one leaves and a new pair comes

def test_relay():
    relay=subprocess.Popen([sys.executable,"relay.py"],stdout=subprocess.DEVNULL)
    try:
        time.sleep(1)
        assert relay.poll() is None
        for i in range(3):
            client1,client2=join_two()
            assert client1[2]==client2[2]
            prot.send_msg(client1[0],ratchet.ratchet_encrypt(client1[1],"café 😀"))
            assert ratchet.ratchet_decrypt(client2[1],prot.recv_msg(client2[0]))=="café 😀"
            prot.close_sock(client1[0])
            assert prot.recv_msg(client2[0]) is None
            prot.close_sock(client2[0])
    finally:
        relay.kill()


# the evil relay changes the keys so the two numbers must be different

def test_evil_relay():
    relay=subprocess.Popen([sys.executable,"experiments/evil_relay.py"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        assert relay.poll() is None
        client1,client2=join_two()
        assert client1[2]!=client2[2]
        prot.close_sock(client1[0])
        prot.close_sock(client2[0])
    finally:
        relay.kill()


# opens the real window without its mainloop, so the test can press the buttons

def open_window():
    code=open("client.py",encoding="utf-8").read().replace("root.mainloop()","")
    window={}
    exec(code,window)
    return window


# keeps the windows alive until check is true

def wait_windows(windows,check):
    end=time.time()+10
    while not check():
        assert time.time()<end
        for window in windows:
            window["root"].update()
        time.sleep(0.01)


def read_box(window):
    return window["chat_box"].get("1.0","end")


def write_msg(window,text):
    window["entry"].delete(0,"end")
    window["entry"].insert(0,text)
    window["press_send"]()


# panic must delete the screen and the keys on both sides

def test_panic():
    real_exit=os._exit
    relay=subprocess.Popen([sys.executable,"relay.py"],stdout=subprocess.DEVNULL)
    try:
        time.sleep(1)
        win1,win2=open_window(),open_window()
        both=[win1,win2]
        wait_windows(both,lambda:win1["chat"]["state"] and win2["chat"]["state"])
        win1["press_yes"]()
        win2["press_yes"]()

        # the word panic is only a word

        write_msg(win1,"panic")
        write_msg(win1,"p")
        write_msg(win2,"secret")
        wait_windows(both,lambda:"sender: p\n" in read_box(win2) and "secret" in read_box(win1))
        assert "sender: panic" in read_box(win2)

        state1,state2=win1["chat"]["state"],win2["chat"]["state"]
        win2["entry"].insert(0,"half msg")
        closed=[]
        os._exit=closed.append
        win1["press_panic"]()
        assert read_box(win1).strip()==""
        assert state1=={}
        assert win1["root"].state()=="withdrawn"

        wait_windows(both,lambda:win2["again_button"].winfo_manager()!="" and closed)
        assert read_box(win2).strip()=="The other person pressed panic. Everything was deleted !"
        assert win2["entry"].get()==""
        assert state2=={}
        assert win2["chat"]["numb"]==""
        assert win2["chat"]["stop"]
    finally:
        os._exit=real_exit
        relay.kill()


for name,test in list(globals().items()):
    if name.startswith("test_"):
        test()
        print("OK. ",name)
print("all tests passed !")
