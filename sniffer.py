from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

def packet_callback(packet):
    if packet.haslayer(IP):
        ip = packet[IP]

        print("=" * 50)
        print("Source IP      :", ip.src)
        print("Destination IP :", ip.dst)

        if packet.haslayer(TCP):
            print("Protocol       : TCP")
            print("Source Port    :", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
            print("Source Port    :", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        elif packet.haslayer(ICMP):
            print("Protocol       : ICMP")

        print("Packet Length  :", len(packet))

print("Basic Network Sniffer")
print("Press Ctrl + C to stop...\n")

sniff(prn=packet_callback, store=False)+                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   