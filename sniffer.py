from scapy.all import *

# Function to process packets
def packet_callback(packet):

    print("\n========================")
    print("Packet Captured")
    print("========================")

    # Check if packet has IP layer
    if packet.haslayer(IP):

        ip_layer = packet[IP]

        print("Source IP      :", ip_layer.src)
        print("Destination IP :", ip_layer.dst)
        print("Protocol Number:", ip_layer.proto)

        # Detect protocol type
        if packet.haslayer(TCP):
            print("Protocol Name  : TCP")

        elif packet.haslayer(UDP):
            print("Protocol Name  : UDP")

        elif packet.haslayer(ICMP):
            print("Protocol Name  : ICMP")

        # Show payload data
        if packet.haslayer(Raw):

            print("\nPayload Data:")
            print(packet[Raw].load)

# Start sniffing
print("Starting Packet Sniffer...")
print("Press CTRL + C to stop.\n")

sniff(prn=packet_callback, store=False)
