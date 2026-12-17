# SecureIoT UDP packet sender over Tailscale

The network host mirrors traffic from the six OVS bridges to internal ports named `sec-mir-s1-ovs` through `sec-mir-s6-ovs`. The packet sender reads those interfaces and sends one Ethernet frame per UDP datagram to the Security host at its Tailscale IPv4 address and UDP port 9000.

## One-time installation

```bash
cd ~/Desktop/IoT-devices
cp .env.example .env
# Edit .env; keep tokens and keys local.
source .env
chmod +x configure_packet_sender_from_env.sh
./configure_packet_sender_from_env.sh
sudo ./install_packet_sender.sh
```

The installer enables `security-packet-sender.service`, but the service captures useful traffic only after Mininet has created the OVS mirror interfaces.

## Run order

Start Tailscale and verify the Security peer first:

```bash
sudo systemctl enable --now tailscaled
sudo tailscale ping 100.104.136.59
```

Start Ryu on TCP port 6633, then start Mininet using the project's normal `Real_network_topology.py` command. Mininet calls `packet_mirror_lifecycle.py`, which verifies the sender config, checks Tailscale reachability, applies the six mirrors, brings their internal ports UP, and starts the systemd sender.

Verify the sender:

```bash
ip -br link | grep 'sec-mir'
sudo systemctl status security-packet-sender.service --no-pager
sudo journalctl -u security-packet-sender.service -f
```

The log should eventually contain `forwarded frames=`. On the Security host, verify delivery with:

```bash
sudo ss -lunp | grep ':9000'
sudo tcpdump -ni tailscale0 udp port 9000
```

UDP sends one complete frame per datagram. Frames larger than the Tailscale path MTU can be dropped; the sender logs this limitation. The sender forwards mirrored traffic only; it does not make security decisions.
