import psutil
import os
import scapy.all as scapy
import pandas as pd

io = psutil.net_io_counters(pernic=True)
# all_macs = {iface.values() for iface in io.items()}

# s = scapy.sniff(count=2, timeout=10)
scapy.sniff(prn=lambda x:x.summary(), count=5)
# if (s): 
#     s.summary()
# else:
#     print("timeout")

process_name = "brave.exe"
for proc in psutil.process_iter(['pid','name']):
    if(proc.info['name'] == process_name):
        #psutil to identify process by name, then return the pid of the specific process
        pid = proc.info['pid']
        break

#dictionary to map connection to process
connection2pid = {}

psutil.net_connections()

def process_packet(packet):
    try:
        packet_connection = (packet.sport, packet.dport)
    except (AttributeError, IndexError):
        pass
    else:
        packet_pid = connection2pid.get(packet_connection)
        if packet_pid:
            if packet.src in all_macs: #if packet source is from our own mac
                #is outgoing traffic
                print("outgoing")
            else:
                #is incoming traffic
                print("incoming")
            print(pid)
            
def get_connections():
    global connection2pid
    
        
# print(io)
