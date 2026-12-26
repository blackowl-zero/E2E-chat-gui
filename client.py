import os
import socket
import threading
import queue
import tkinter as tk
import crypto
import prot
import handshake
import ratchet
from cryptography.exceptions import InvalidTag


# the network threads put here what happened and the window reads it.
# only the window touches the chat dict and the keys.

events=queue.Queue()

chat={"sock":None,"outbox":None,"state":None,"numb":"","confirmed":False,"waiting":[],"tries":0,"stop":False}


# NETWORK

# sends the packets, so the window never freezes

def send_loop(sock,outbox):
    while True:
        packet=outbox.get()
        if packet is None:
            break
        try:
            prot.send_msg(sock,packet)
        except OSError:
            break


# one connection from the start to the end

def run_connection():
    sock = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    outbox=queue.Queue()
    try:
        sock.connect(("127.0.0.1",5000))
        prot.keep_alive(sock)
        events.put(("connected",sock))

        my_private=crypto.X25519PrivateKey.generate()
        my_public=my_private.public_key().public_bytes_raw()
        their_commit=handshake.swap_commits(sock,my_public)
        events.put(("try",None))
        their_public=handshake.swap_publics(sock,my_public,their_commit)
        state=ratchet.start_ratchet(my_private,their_public)
        numb=crypto.sefty_numb(my_public,their_public)
        threading.Thread(target=send_loop,args=(sock,outbox),daemon=True).start()
        events.put(("number",(state,numb,outbox)))

        while True:
            packet=prot.recv_msg(sock)
            if packet is None:
                break
            events.put(("packet",packet))
    except ValueError:
        events.put(("broken",None))
    except OSError:
        pass
    outbox.put(None)
    prot.close_sock(sock)
    events.put(("closed",None))


# WINDOW

root=tk.Tk()
root.title("E2E Chat")
root.geometry("420x520")

panic_button=tk.Button(root,text="PANIC",bg="red",fg="white",takefocus=0)
panic_button.pack(anchor="e",padx=8,pady=4)

status=tk.Label(root,text="",wraplength=400,pady=8)
status.pack()

# the number and its buttons, takefocus=0 so enter and space never press them

numb_frame=tk.Frame(root)
numb_label=tk.Label(numb_frame,text="",font=("Consolas",32))
numb_label.pack()
yes_button=tk.Button(numb_frame,text="Same",takefocus=0)
yes_button.pack(side="left",expand=True,pady=8)
no_button=tk.Button(numb_frame,text="Different",takefocus=0)
no_button.pack(side="right",expand=True,pady=8)

again_button=tk.Button(root,text="Connect again",takefocus=0)

bottom=tk.Frame(root)
bottom.pack(side="bottom",fill="x",padx=8,pady=8)
entry=tk.Entry(bottom,font=("Segoe UI",12))
entry.pack(side="left",fill="x",expand=True)
send_button=tk.Button(bottom,text="Send")
send_button.pack(side="right")

chat_box=tk.Text(root,state="disabled",wrap="word",bg="white",font=("Segoe UI",12))
chat_box.pack(fill="both",expand=True,padx=8)
chat_box.tag_config("me",foreground="blue")
chat_box.tag_config("other",foreground="dark green")
chat_box.tag_config("info",foreground="gray")


# writes one line in the chat, tag gives the color

def show_line(text,tag):
    chat_box.config(state="normal")
    chat_box.insert("end",text+"\n",tag)
    chat_box.config(state="disabled")
    chat_box.see("end")


def start_connection():
    again_button.pack_forget()
    status.config(text="waiting for the other client...")
    threading.Thread(target=run_connection,daemon=True).start()


# closes the chat and does not connect again without the button

def stop_chat(text):
    chat["stop"]=True
    chat["state"]=None
    show_line(text,"info")
    prot.close_sock(chat["sock"])


# deletes the screen and all the keys of this chat

def wipe_chat():
    chat_box.config(state="normal")
    chat_box.delete("1.0","end")
    chat_box.config(state="disabled")
    entry.delete(0,"end")
    numb_label.config(text="")
    if chat["state"] is not None:
        chat["state"].clear()
    chat["state"]=None
    chat["numb"]=""
    chat["waiting"]=[]


# opens a packet, any wrong packet closes the chat.
# the first letter says what it is, m for msg and p for panic.

def open_packet(packet):
    if chat["state"] is None:
        return
    try:
        text=ratchet.ratchet_decrypt(chat["state"],packet)
    except (InvalidTag,ValueError):
        stop_chat("WARNING: someone touched the messages !")
        return
    if text=="p":
        wipe_chat()
        stop_chat("The other person pressed panic. Everything was deleted !")
    else:
        show_line("sender: "+prot.clean_text(text[1:]),"other")


# what to do for every event

def on_number(state,numb,outbox):
    chat["state"]=state
    chat["numb"]=numb[:3]+" "+numb[3:]
    chat["outbox"]=outbox
    status.config(text="Read the number to the other person on the phone. Do they see the same ?")
    numb_label.config(text=chat["numb"])
    numb_frame.pack(after=status,fill="x")


# before the confirm the packets stay encrypted

def on_packet(packet):
    if chat["confirmed"]:
        open_packet(packet)
    elif chat["state"] is not None:
        chat["waiting"].append(packet)
        if len(chat["waiting"])>100:
            stop_chat("Too many messages came before the confirm !")


def on_closed():
    numb_frame.pack_forget()
    if chat["confirmed"] and not chat["stop"]:
        show_line("The connection has closed ! The last messages may not have arrived.","info")

    # if it closed while the number was on the screen, the next number is a new one

    elif chat["state"] is not None:
        chat["stop"]=True
        show_line("It closed before the confirm ! The next number will be a new one, compare again.","info")

    chat["state"]=None
    chat["confirmed"]=False
    chat["waiting"]=[]

    if chat["stop"] or chat["tries"]>=3:
        status.config(text="disconnected.")
        again_button.pack(after=status)
    else:
        status.config(text="No connection. trying again...")
        root.after(3000,start_connection)


# what the buttons do

def press_yes():
    if chat["state"] is None:
        return
    chat["confirmed"]=True
    chat["tries"]=0
    numb_frame.pack_forget()
    status.config(text="connected. safety number: "+chat["numb"])
    show_line("new chat.","info")
    for packet in chat["waiting"]:
        open_packet(packet)
    chat["waiting"]=[]
    entry.focus()

def press_no():
    if chat["state"] is not None:
        stop_chat("The numbers are different, someone may be in the middle !")

def press_again():
    chat["stop"]=False
    chat["tries"]=0
    start_connection()

def press_send(event=None):
    text=prot.clean_text(entry.get())
    if text.strip()=="" or chat["state"] is None or not chat["confirmed"]:
        return
    if len(text)>4000:
        show_line("The message is too big, 4000 characters max.","info")
        return
    chat["outbox"].put(ratchet.ratchet_encrypt(chat["state"],"m"+text))
    show_line("me: "+text,"me")
    entry.delete(0,"end")

# hides the window, tells the other side to delete too and then closes the program.
# the timer closes the program after 1 second even if the window is stuck,
# the 1 second is for the packet to leave.

def press_panic():
    threading.Timer(1,os._exit,args=(0,)).start()
    root.withdraw()
    if chat["state"] is not None and chat["confirmed"]:
        chat["outbox"].put(ratchet.ratchet_encrypt(chat["state"],"p"))
    wipe_chat()

panic_button.config(command=press_panic)
yes_button.config(command=press_yes)
no_button.config(command=press_no)
again_button.config(command=press_again)
send_button.config(command=press_send)
entry.bind("<Return>",press_send)


# reads the events 10 times every second

def read_events():
    while not events.empty():
        name,data=events.get()
        if name=="connected":
            chat["sock"]=data
        elif name=="try":
            chat["tries"]+=1
        elif name=="number":
            on_number(*data)
        elif name=="packet":
            on_packet(data)
        elif name=="broken":
            stop_chat("WARNING: someone touched the connection !")
        elif name=="closed":
            on_closed()
    root.after(100,read_events)


start_connection()
read_events()
root.mainloop()
